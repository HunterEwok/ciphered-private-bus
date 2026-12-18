/* SPDX-License-Identifier: MPL-2.0 */
/* Copyright (C) 2026 HunterEwok */

/*
 * Ciphered Private Bus C interface, for specification version 1.0.0.
 *
 * Built from docs/spec/api.toml by .github/scripts/check_api.py; do not edit by hand.
 * docs/spec/api.md describes the interface.
 */

#ifndef CPB_H
#define CPB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ----------------------------------------------------------------- constants */

/**
 * Major version of this interface. A change of the major version may break source and binary
 * compatibility.
 */
#define CPB_API_VERSION_MAJOR 0u

/**
 * Minor version of this interface. A later minor version only adds functions, enumeration values
 * and structure fields at the end.
 */
#define CPB_API_VERSION_MINOR 1u

/**
 * Patch number of this interface. It changes no declaration.
 */
#define CPB_API_VERSION_PATCH 0u

/**
 * Bit position of the major version in the value cpb_api_version returns.
 */
#define CPB_API_VERSION_MAJOR_SHIFT 16u

/**
 * Bit position of the minor version in the value cpb_api_version returns; the patch number is in
 * the bits below it.
 */
#define CPB_API_VERSION_MINOR_SHIFT 8u

/**
 * The major specification version that the core speaks (format 3.2).
 */
#define CPB_SPECIFICATION_MAJOR_VERSION 1u

/**
 * The minor specification version that the core speaks (format 3.2).
 */
#define CPB_SPECIFICATION_MINOR_VERSION 0u

/**
 * Length in bytes of the salt of display names (format 2.4, Nsalt).
 */
#define CPB_SALT_LENGTH 32u

/**
 * Length in bytes of the secret of a bootstrapping code (format 2.4, Ncode).
 */
#define CPB_CODE_SECRET_LENGTH 32u

/**
 * Length in bytes of a key pointer (format 2.4, Nkp).
 */
#define CPB_KEY_POINTER_LENGTH 8u

/**
 * The most lines of a group state, and so the most group members (format 2.4).
 */
#define CPB_MAX_MEMBERS 65535u

/**
 * The greatest epoch number (format 2.4).
 */
#define CPB_MAX_EPOCH 65535u

/**
 * The group state number of a group closure (format 2.4).
 */
#define CPB_CLOSURE_STATE_NUMBER 4294967295u

/**
 * The most line indexes in the list form of a line set (format 2.4).
 */
#define CPB_MAX_LINE_LIST_ENTRIES 4096u

/**
 * The most hashes in the path of an inclusion proof (format 2.4).
 */
#define CPB_MAX_PATH_HASHES 16u

/**
 * The longest display name in bytes (format 2.4).
 */
#define CPB_MAX_DISPLAY_NAME_LENGTH 255u

/**
 * The longest payload of a data packet in bytes (format 2.4).
 */
#define CPB_MAX_PAYLOAD_LENGTH 1024u

/**
 * The default number of owner key updates a host keeps (format 13.3).
 */
#define CPB_DEFAULT_KEPT_OWNER_KEY_UPDATES 255u

/**
 * The most runs a set of line indexes holds in the form of runs (format 5).
 */
#define CPB_MAX_LINE_RUNS 2047u

/**
 * The shortest session lifetime, in seconds, a group state may give (format 6.1).
 */
#define CPB_MIN_SESSION_LIFETIME 1u

/**
 * The fewest iterations of PBKDF2 for the registration of a short bootstrapping code (format 8.6).
 */
#define CPB_MIN_PBKDF_ITERATIONS 1000u

/**
 * The most iterations of PBKDF2 for the registration of a short bootstrapping code (format 8.6).
 */
#define CPB_MAX_PBKDF_ITERATIONS 100000u

/**
 * Failed attempts after which a new device takes no more attempts with its short bootstrapping
 * code, and the host closes it (format 8.6).
 */
#define CPB_MAX_SHORT_CODE_FAILURES 20u

/**
 * Failed attempts in a row after which the window of a short bootstrapping code closes in the suite
 * with SESPAKE (format 8.6).
 */
#define CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW 5u

/**
 * The longest time, in seconds, a window for a short bootstrapping code stays open (format 8.6).
 */
#define CPB_MAX_SHORT_CODE_WINDOW_SECONDS 900u

/**
 * The longest short bootstrapping code of any cipher suite, in decimal digits: a ceiling of the
 * interface for the buffer of the code. short_code_digits of cpb_get_suite_lengths gives the digits
 * of a suite (format 8.6).
 */
#define CPB_MAX_SHORT_CODE_DIGITS 11u

/**
 * The longest hash output the interface can carry, as long as that of SHA-512: the length of a key
 * reference, a session reference and a code number. A ceiling of the interface, not a length of a
 * suite: Nh of every cipher suite is at most this (format 4.2), and a new cipher suite does not
 * change it.
 */
#define CPB_MAX_HASH_LENGTH 64u

/**
 * The longest transport address the core keeps, in bytes. The core does not read it; it hands it
 * back with the messages it sends.
 */
#define CPB_MAX_TRANSPORT_ADDRESS_LENGTH 64u

/**
 * Bytes from a random source the core or the tool needs to make its first random seed, when it
 * holds none: 3s/2 for the security strength s of 256 bits of HMAC_DRBG with SHA-256 (NIST SP
 * 800-90C, 2.6 item 11 and 4.3.1 item 7; NIST SP 800-90A Rev. 1, 8.6.7).
 */
#define CPB_MIN_ENTROPY_LENGTH 48u

/**
 * Alignment in bytes of the memory the application gives to a core or a tool.
 */
#define CPB_MEMORY_ALIGNMENT 16u

/**
 * Milliseconds in one second, to compare a time of the interface with a lifetime of the format.
 */
#define CPB_MILLISECONDS_PER_SECOND 1000u

/**
 * The largest value of every enumeration, so that every enumeration is 32 bits wide in every C
 * compiler.
 */
#define CPB_ENUM_MAX_VALUE 2147483647u

/**
 * The interface version as cpb_api_version returns it.
 */
#define CPB_API_VERSION \
    ((CPB_API_VERSION_MAJOR << CPB_API_VERSION_MAJOR_SHIFT) | \
     (CPB_API_VERSION_MINOR << CPB_API_VERSION_MINOR_SHIFT) | CPB_API_VERSION_PATCH)

/* -------------------------------------------------------------- enumerations */

/**
 * The result of every function. A function that returns anything other than CPB_STATUS_OK or
 * CPB_STATUS_EMPTY also queues a log record that tells the cause. The class of every status
 * (cpb_status_class) is fixed in this description.
 */
typedef enum cpb_status {
    /**
     * Done.
     */
    CPB_STATUS_OK = 0,
    /**
     * A poll function has nothing to give now. Not an error.
     */
    CPB_STATUS_EMPTY = 1,
    /**
     * The core discarded the message it was given (format 3.5) and sends nothing in answer. Not an
     * error of the caller: the log record names the check that failed.
     */
    CPB_STATUS_DISCARDED = 2,
    /**
     * An argument is out of its range, a pointer that must not be NULL is NULL, or a struct_size is
     * smaller than the structure of this interface version.
     */
    CPB_STATUS_INVALID_ARGUMENT = 3,
    /**
     * An output buffer is too small; the length it needs is returned.
     */
    CPB_STATUS_BUFFER_TOO_SMALL = 4,
    /**
     * The memory given to init is smaller than the size the memory_size function returned for the
     * same configuration.
     */
    CPB_STATUS_MEMORY_TOO_SMALL = 5,
    /**
     * The memory given to init is not aligned to CPB_MEMORY_ALIGNMENT.
     */
    CPB_STATUS_MISALIGNED_MEMORY = 6,
    /**
     * The cipher suite is not one the library or the configuration supports (format 4.11).
     */
    CPB_STATUS_UNSUPPORTED_CIPHER_SUITE = 7,
    /**
     * The core holds no random seed and has fewer than CPB_MIN_ENTROPY_LENGTH bytes from a random
     * source, so it makes no key or random value (format 15).
     */
    CPB_STATUS_NEEDS_ENTROPY = 8,
    /**
     * The call does not fit the state of the object, for example a record loaded after the session
     * started, or any call after cpb_core_wipe or cpb_tool_wipe.
     */
    CPB_STATUS_WRONG_STATE = 9,
    /**
     * The group state the core holds gives no permission for this action (goal 7).
     */
    CPB_STATUS_NOT_PERMITTED = 10,
    /**
     * The host has suspended the outgoing transfers of this device (goal 9).
     */
    CPB_STATUS_SUSPENDED = 11,
    /**
     * The device holds no group state certificate in this session yet and sends no transfer (goal
     * 9).
     */
    CPB_STATUS_NOT_READY = 12,
    /**
     * The core holds no session of the named device.
     */
    CPB_STATUS_NO_PEER_SESSION = 13,
    /**
     * The packet number is beyond the declared transfer length, or the transfer already sent its
     * last packet (goal 4).
     */
    CPB_STATUS_TRANSFER_LIMIT = 14,
    /**
     * The core holds no such transfer: it never opened it, the transfer ended (goal 3), or the
     * application cancelled it (cpb_core_cancel_transfer).
     */
    CPB_STATUS_UNKNOWN_TRANSFER = 15,
    /**
     * A number reached its largest value and does not wrap (format 13.2).
     */
    CPB_STATUS_NUMBER_EXHAUSTED = 16,
    /**
     * A table of the core is full: the limits given to memory_size are reached.
     */
    CPB_STATUS_CAPACITY = 17,
    /**
     * The device has stopped in this group: its own key is copied, the host could not bring it to
     * the current epoch, the group owner removed it, or it took the group closure as a group
     * member. It returns only by bootstrapping with a new device key (goals 2, 8 and 10).
     */
    CPB_STATUS_STOPPED = 18,
    /**
     * The call is for the host, and this device is not the host of the group state it holds.
     */
    CPB_STATUS_NOT_HOST = 19,
    /**
     * The application reported that it could not write a record; the core sends nothing that
     * depends on it.
     */
    CPB_STATUS_STORAGE_FAILED = 20,
    /**
     * A record given to load_record is malformed or does not agree with the records loaded before
     * it.
     */
    CPB_STATUS_INVALID_RECORD = 21,
    /**
     * A defect of the library. The log record holds the details; please report it.
     */
    CPB_STATUS_INTERNAL = 22,
    /**
     * The library was built without the part this function belongs to, for example a build for
     * devices that never host (cpb_build_features).
     */
    CPB_STATUS_NOT_BUILT = 23,
    /**
     * The application cancelled a signature request; the message that waited for it is not sent.
     */
    CPB_STATUS_SIGNATURE_CANCELLED = 24,
    /**
     * The draft names a host whose limits, as the application gave them, hold fewer group members
     * than the draft has. The draft is changed; a person confirms or names another host. Such a
     * host does not certify the group state, so no group member accepts it (goal 2) and the group
     * stays on the earlier one, as while a host is unavailable (goal 5).
     */
    CPB_STATUS_HOST_MAY_LACK_MEMORY = 26,
    /**
     * The cipher suite does not define what the call needs, such as a short bootstrapping code in
     * suite 0x0006 (format 4.2, 8.6).
     */
    CPB_STATUS_NOT_IN_SUITE = 27,
    /**
     * A record given to load_record has a newer form than this library reads: a newer library is
     * needed. The library never writes an older form back (api.md 5.2).
     */
    CPB_STATUS_RECORD_TOO_NEW = 28,
    /**
     * The group state certificate the core holds revokes the other device's key; the core deals
     * with it again once a later group state certificate no longer revokes it (goal 8, format 6.7).
     */
    CPB_STATUS_PEER_KEY_REVOKED = 29,
    /**
     * The core has checked evidence that the other device's key is copied and deals with it no more
     * (goal 8).
     */
    CPB_STATUS_PEER_KEY_COPIED = 30,
    /**
     * No window for the short bootstrapping code is open, or its code is spent; a person opens a
     * window, or the device issues a new code (format 8.6).
     */
    CPB_STATUS_SHORT_CODE_WINDOW_CLOSED = 31,
    /**
     * The external key store could not delete the owner key of an epoch that has ended. The group
     * owner has to delete it there or keep that store safe: a stolen owner key of an ended epoch
     * gives the attacker the group members still in that epoch (format 11).
     */
    CPB_STATUS_KEY_NOT_ERASED = 32,
    /**
     * Host after the group closure: the core only brings group members that fell behind to the
     * epoch of the group closure; it sends no transfer, bootstraps no device and issues no group
     * state certificate (goal 10, format 6.6).
     */
    CPB_STATUS_GROUP_CLOSED = 33,
    /**
     * The core or the tool has queued the new random seed of this startup as a record and makes no
     * key or random value until the application confirms it (format 15); call again after the
     * confirmation.
     */
    CPB_STATUS_SEED_NOT_STORED = 34,
    /**
     * The queue of outgoing packets is full; send again after CPB_EVENT_TRANSFER_WRITABLE. Not an
     * error of the transfer.
     */
    CPB_STATUS_BLOCKED = 25,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_STATUS_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_status;

/**
 * How much of the cause of an error a description shows (Section 9 of api.md).
 */
typedef enum cpb_diagnostics_mode {
    /**
     * Debug in a debug build of the library, release in a release build. The default.
     */
    CPB_DIAGNOSTICS_FOLLOW_BUILD = 0,
    /**
     * A description holds a short polite message; the cause is in the log record only.
     */
    CPB_DIAGNOSTICS_RELEASE = 1,
    /**
     * A description holds the message and under it the cause: status, check, section of the
     * specification and underlying code.
     */
    CPB_DIAGNOSTICS_DEBUG = 2,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_DIAGNOSTICS_MODE_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_diagnostics_mode;

/**
 * What the application can do about a status (cpb_status_class).
 */
typedef enum cpb_error_class {
    /**
     * Not an error: CPB_STATUS_OK, CPB_STATUS_EMPTY.
     */
    CPB_ERROR_CLASS_NONE = 0,
    /**
     * Expected on a network the attacker controls; nothing to do: CPB_STATUS_DISCARDED.
     */
    CPB_ERROR_CLASS_EXPECTED = 1,
    /**
     * The call may succeed later without a person: the device is not ready or suspended, a table is
     * full, a write failed.
     */
    CPB_ERROR_CLASS_RETRY_LATER = 2,
    /**
     * A person has to act: give a new group state, a new bootstrapping code, or a signature that
     * was cancelled.
     */
    CPB_ERROR_CLASS_NEEDS_PERSON = 3,
    /**
     * The call cannot succeed with this object or these arguments: a defect of the caller or the
     * library, or a core stopped in its group.
     */
    CPB_ERROR_CLASS_UNRECOVERABLE = 4,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_ERROR_CLASS_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_error_class;

/**
 * A part of the interface a build of the library may leave out; cpb_build_features returns the
 * parts present as a set of these bits.
 */
typedef enum cpb_build_feature {
    /**
     * The core can host a group: the host functions and records.
     */
    CPB_BUILD_FEATURE_HOST = 1,
    /**
     * The group owner's tool.
     */
    CPB_BUILD_FEATURE_TOOL = 2,
    /**
     * The core and the tool can hold private keys themselves (CPB_KEY_IN_LIBRARY); without it every
     * key is external.
     */
    CPB_BUILD_FEATURE_KEY_IN_LIBRARY = 4,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_BUILD_FEATURE_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_build_feature;

/**
 * The weight of a log record.
 */
typedef enum cpb_log_level {
    /**
     * A call failed or the core stopped in its group.
     */
    CPB_LOG_ERROR = 0,
    /**
     * The core dropped something it held, for example a key after too many failed packets (format
     * 9.10).
     */
    CPB_LOG_WARNING = 1,
    /**
     * The core discarded a message (format 3.5). Expected on a network the attacker controls.
     */
    CPB_LOG_NOTICE = 2,
    /**
     * A step of the core, for tracing. Queued only in debug mode.
     */
    CPB_LOG_DEBUG = 3,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_LOG_LEVEL_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_log_level;

/**
 * The rule of the specification that a log record is about: the check that discarded a message, or
 * the condition that a call did not meet.
 */
typedef enum cpb_check {
    /**
     * No rule of the specification; see the status.
     */
    CPB_CHECK_NONE = 0,
    /**
     * The major version differs from the core's own (format 3.2, 3.6).
     */
    CPB_CHECK_MAJOR_VERSION = 1,
    /**
     * A message kind or packet kind the core does not know (format 3.5).
     */
    CPB_CHECK_UNKNOWN_KIND = 2,
    /**
     * A cipher suite the core does not implement or the group does not use (format 3.5, 4.1).
     */
    CPB_CHECK_CIPHER_SUITE = 3,
    /**
     * The length field disagrees with the bytes delivered (format 3.5, 12).
     */
    CPB_CHECK_LENGTH = 4,
    /**
     * A malformed list, a value outside its field, or bytes beyond the last field (format 2.2, 3.3,
     * 3.5).
     */
    CPB_CHECK_MALFORMED = 5,
    /**
     * A signature does not verify (format 3.4).
     */
    CPB_CHECK_SIGNATURE = 6,
    /**
     * Decap rejected an encapsulation (format 4.9).
     */
    CPB_CHECK_DECAPSULATION = 7,
    /**
     * No key of the core opens the packet (format 9.3).
     */
    CPB_CHECK_PACKET_KEY = 8,
    /**
     * The packet kind does not belong to the exchange or direction of its key (format 9.4).
     */
    CPB_CHECK_PACKET_KIND_FOR_KEY = 9,
    /**
     * A key reached Nfail and was dropped (format 9.10).
     */
    CPB_CHECK_FAILED_AUTHENTICATION_LIMIT = 10,
    /**
     * An addressed message names another session or device (format 7.2, 8.3).
     */
    CPB_CHECK_ADDRESSEE = 11,
    /**
     * The group state gives the sender no permission (goal 7).
     */
    CPB_CHECK_PERMISSION = 12,
    /**
     * The sender is suspended (goal 9).
     */
    CPB_CHECK_SUSPENSION = 13,
    /**
     * No group state certificate yet in this session, and the sender is not the host (goal 9).
     */
    CPB_CHECK_CERTIFICATE_FIRST = 14,
    /**
     * The packet is for another session of the receiver, or from a session of the sender older than
     * the one held (goal 7).
     */
    CPB_CHECK_SESSION = 15,
    /**
     * The packet was made under another group state, or a group state or group state certificate is
     * older than the one held (goals 2, 9; format 6.7).
     */
    CPB_CHECK_GROUP_STATE_NUMBER = 16,
    /**
     * A group state differs from one accepted under the same number (goal 2).
     */
    CPB_CHECK_CONFLICTING_GROUP_STATE = 17,
    /**
     * A message of another epoch than the one the core can take (goal 10, format 6.5).
     */
    CPB_CHECK_EPOCH = 18,
    /**
     * A transfer or packet number at or below a threshold of the receiver (goal 4).
     */
    CPB_CHECK_THRESHOLD = 19,
    /**
     * A packet beyond the transfer length or the receiver's limit (goal 4).
     */
    CPB_CHECK_TRANSFER_LENGTH = 20,
    /**
     * A packet taken before (goal 7, format 9.12).
     */
    CPB_CHECK_ONCE = 21,
    /**
     * The device holds evidence or a reference that the sender's key is copied (goal 8).
     */
    CPB_CHECK_COPIED_KEY = 22,
    /**
     * The core holds the group closure: a group member takes nothing further, and the host takes no
     * group state, HostLine or packet (goal 10, format 6.6).
     */
    CPB_CHECK_GROUP_CLOSED = 23,
    /**
     * The core takes no step in its group (goals 8, 10; format 9.8).
     */
    CPB_CHECK_STOPPED = 24,
    /**
     * A line does not lead to the signed root (format 6.2).
     */
    CPB_CHECK_INCLUSION_PROOF = 25,
    /**
     * A message about a device whose line the core does not hold (format 7.1, 7.3).
     */
    CPB_CHECK_LINE_NOT_HELD = 26,
    /**
     * A wrong binder, an unknown or closed bootstrapping code, or a key the code does not name
     * (format 8.2, 8.3).
     */
    CPB_CHECK_BOOTSTRAPPING_CODE = 27,
    /**
     * A message that only the host of the group state may make came from another device (format
     * 9.6, 9.8).
     */
    CPB_CHECK_HOST = 28,
    /**
     * An owner request that fails to open, is malformed, or carries an authorization that does not
     * verify with the owner key of the epoch the core held when it opened the request (format
     * 11.3). A core that is no longer the host answers with an empty list (format 11.4).
     */
    CPB_CHECK_OWNER_REQUEST = 29,
    /**
     * The group state certificate the core holds revokes the sender's key (goal 8, format 6.7).
     */
    CPB_CHECK_KEY_REVOKED = 31,
    /**
     * A key confirmation of a short bootstrapping code did not verify, or its window is closed
     * (format 8.6).
     */
    CPB_CHECK_SHORT_CODE = 32,
    /**
     * A proof of absence in a HostLine or a group state update packet does not verify (format 6.8,
     * 7.4, 9.7).
     */
    CPB_CHECK_ABSENCE_PROOF = 33,
    /**
     * An owner key update or group closure reveals a key whose hash is not the next owner key hash
     * of the Group (format 6.5, 6.6).
     */
    CPB_CHECK_NEXT_OWNER_KEY = 34,
    /**
     * A table of the core is full (outside the bus: goals, Outside the Bus).
     */
    CPB_CHECK_CAPACITY = 30,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_CHECK_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_check;

/**
 * The cipher suites of the message format (format 4.1).
 */
typedef enum cpb_cipher_suite {
    /**
     * Suite 0x0001 (format 4.3).
     */
    CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256 = 1,
    /**
     * Suite 0x0002 (format 4.4).
     */
    CPB_CIPHER_SUITE_MLDSA44_SLHDSA192S_XWING = 2,
    /**
     * Suite 0x0003 (format 4.5).
     */
    CPB_CIPHER_SUITE_MLDSA65_MLDSA87_XWING = 3,
    /**
     * Suite 0x0004 (format 4.6).
     */
    CPB_CIPHER_SUITE_MLDSA87_MLKEM1024_AES256GCM_SHA384 = 4,
    /**
     * Suite 0x0005 (format 4.7).
     */
    CPB_CIPHER_SUITE_GOST256_GOST512_KUZNYECHIKMGM = 5,
    /**
     * Suite 0x0006 (format 4.8).
     */
    CPB_CIPHER_SUITE_SM2_SM4GCM_SM3 = 6,
    /**
     * The first value of the private range (format 4.10).
     */
    CPB_CIPHER_SUITE_PRIVATE_USE_FIRST = 61440,
    /**
     * The last value of the private range (format 4.10).
     */
    CPB_CIPHER_SUITE_PRIVATE_USE_LAST = 65535,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_CIPHER_SUITE_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_cipher_suite;

/**
 * The kinds of bus messages (format 3.1), as log records name them.
 */
typedef enum cpb_message_kind {
    /**
     * GroupState (format 6.1).
     */
    CPB_MESSAGE_GROUP_STATE = 1,
    /**
     * FullGroupState (format 6.4).
     */
    CPB_MESSAGE_FULL_GROUP_STATE = 2,
    /**
     * DisplayNames (format 6.3).
     */
    CPB_MESSAGE_DISPLAY_NAMES = 3,
    /**
     * GroupClosure (format 6.6).
     */
    CPB_MESSAGE_GROUP_CLOSURE = 4,
    /**
     * OwnerKeyUpdate (format 6.5).
     */
    CPB_MESSAGE_OWNER_KEY_UPDATE = 5,
    /**
     * GroupStateCertificate (format 6.7).
     */
    CPB_MESSAGE_GROUP_STATE_CERTIFICATE = 7,
    /**
     * SessionAnnouncement (format 7.1).
     */
    CPB_MESSAGE_SESSION_ANNOUNCEMENT = 8,
    /**
     * AddressedSessionAnnouncement (format 7.2).
     */
    CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT = 9,
    /**
     * CopiedKeyEvidence (format 7.3).
     */
    CPB_MESSAGE_COPIED_KEY_EVIDENCE = 10,
    /**
     * BootstrappingCode (format 8.1).
     */
    CPB_MESSAGE_BOOTSTRAPPING_CODE = 11,
    /**
     * BootstrappingCodeNamedDevice (format 8.1).
     */
    CPB_MESSAGE_BOOTSTRAPPING_CODE_NAMED_DEVICE = 12,
    /**
     * BootstrappingCodeFromDevice (format 8.1).
     */
    CPB_MESSAGE_BOOTSTRAPPING_CODE_FROM_DEVICE = 13,
    /**
     * NewDeviceAnnouncement (format 8.2).
     */
    CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT = 14,
    /**
     * BootstrapHostAnnouncement (format 8.3).
     */
    CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT = 15,
    /**
     * BootstrapDeviceAnnouncement (format 8.4).
     */
    CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT = 16,
    /**
     * AdmissionRequest (format 8.5).
     */
    CPB_MESSAGE_ADMISSION_REQUEST = 17,
    /**
     * Packet (format 9.1).
     */
    CPB_MESSAGE_PACKET = 18,
    /**
     * OwnerRequest (format 11.3).
     */
    CPB_MESSAGE_OWNER_REQUEST = 19,
    /**
     * HostResponse (format 11.4).
     */
    CPB_MESSAGE_HOST_RESPONSE = 20,
    /**
     * OwnerRequestAuthorization (format 11.3).
     */
    CPB_MESSAGE_OWNER_REQUEST_AUTHORIZATION = 22,
    /**
     * HostLine (format 7.4).
     */
    CPB_MESSAGE_HOST_LINE = 23,
    /**
     * AnnouncementWithLine (format 7.5).
     */
    CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE = 24,
    /**
     * ShortCodeAnnouncement (format 8.6).
     */
    CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT = 25,
    /**
     * ShortCodeHostAnnouncement (format 8.6).
     */
    CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT = 26,
    /**
     * ShortCodeDeviceAnnouncement (format 8.6).
     */
    CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT = 27,
    /**
     * ShortCodeConfirmation (format 8.6).
     */
    CPB_MESSAGE_SHORT_CODE_CONFIRMATION = 28,
    /**
     * KeyNotInGroup (format 7.6).
     */
    CPB_MESSAGE_KEY_NOT_IN_GROUP = 29,
    /**
     * AnnouncementWithState (format 7.6).
     */
    CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE = 30,
    /**
     * ShortCodeDeviceConfirmation, suite 0x0005 only (format 8.6).
     */
    CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION = 31,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_MESSAGE_KIND_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_message_kind;

/**
 * The kinds of packets (format 9.4), as log records name them.
 */
typedef enum cpb_packet_kind {
    /**
     * Setup packet (format 9.5).
     */
    CPB_PACKET_SETUP = 1,
    /**
     * Data packet (format 9.5).
     */
    CPB_PACKET_DATA = 2,
    /**
     * Certificate packet (format 9.6).
     */
    CPB_PACKET_CERTIFICATE = 3,
    /**
     * Group state update packet (format 9.7).
     */
    CPB_PACKET_GROUP_STATE_UPDATE = 4,
    /**
     * Bootstrap packet (format 9.9).
     */
    CPB_PACKET_BOOTSTRAP = 5,
    /**
     * Bootstrap acknowledgement (format 9.9).
     */
    CPB_PACKET_BOOTSTRAP_ACK = 6,
    /**
     * Update unavailable packet (format 9.8).
     */
    CPB_PACKET_UPDATE_UNAVAILABLE = 7,
    /**
     * State request packet (format 9.11).
     */
    CPB_PACKET_STATE_REQUEST = 8,
    /**
     * Line packet (format 9.13).
     */
    CPB_PACKET_LINE = 9,
    /**
     * Evidence packet (format 9.14).
     */
    CPB_PACKET_EVIDENCE = 10,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_PACKET_KIND_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_packet_kind;

/**
 * Where the application sends the bytes of an output message. The transport chooses the route; the
 * bus treats it as under the attacker's control (format 12).
 */
typedef enum cpb_destination_kind {
    /**
     * Every device the transport can reach for this group: a session announcement, a new device
     * announcement, a group closure.
     */
    CPB_DESTINATION_ALL_DEVICES = 0,
    /**
     * The device named by its key reference; the transport address is the one its last message came
     * from, if any.
     */
    CPB_DESTINATION_DEVICE = 1,
    /**
     * The transport address the message being answered came from, for a device whose key the core
     * does not know yet.
     */
    CPB_DESTINATION_REPLY = 2,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_DESTINATION_KIND_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_destination_kind;

/**
 * What the core is in its group, as the group state it holds says (goal 6: one set of rules, the
 * role follows from the state).
 */
typedef enum cpb_role {
    /**
     * No group yet.
     */
    CPB_ROLE_OUTSIDE = 0,
    /**
     * Bootstrapped: knows the group, but no group state names it yet (goal 2).
     */
    CPB_ROLE_NEW_DEVICE = 1,
    /**
     * A group member.
     */
    CPB_ROLE_MEMBER = 2,
    /**
     * The host of the group state it holds. A newer group state that names another host ends the
     * role at once (CPB_EVENT_HOST_LOST).
     */
    CPB_ROLE_HOST = 3,
    /**
     * The host that took the group closure: it only brings group members that fell behind to the
     * epoch of the group closure (goal 10, format 6.6).
     */
    CPB_ROLE_HOST_AFTER_CLOSURE = 5,
    /**
     * Takes no further step in this group (goals 8 and 10).
     */
    CPB_ROLE_STOPPED = 4,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_ROLE_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_role;

/**
 * Why a core takes no further step in its group.
 */
typedef enum cpb_stop_reason {
    /**
     * Not stopped.
     */
    CPB_STOP_NONE = 0,
    /**
     * The core holds evidence that its own device key is copied (goal 8).
     */
    CPB_STOP_OWN_KEY_COPIED = 1,
    /**
     * The host reported that it cannot bring the device to the current epoch (goal 10, format 9.8).
     */
    CPB_STOP_UPDATE_UNAVAILABLE = 2,
    /**
     * The core took the group closure as a group member, as a device that has been bootstrapped, or
     * as the host of the first group state before it took one (goal 10). The host of the group
     * state it holds does not stop: it reports CPB_EVENT_GROUP_CLOSED (format 6.6).
     */
    CPB_STOP_GROUP_CLOSED = 3,
    /**
     * A later group state the group owner approved does not name the device's key, with the proof
     * that the key is absent: in a HostLine (format 7.4, 7.6), in a group state update packet
     * (format 9.7), or sent by the tool to the core as former host (format 11). It returns to the
     * group only by bootstrapping with a new device key (goal 2).
     */
    CPB_STOP_REMOVED = 5,
    /**
     * The boot count reached its largest value and the last session ended (format 13.2).
     */
    CPB_STOP_BOOT_COUNT_EXHAUSTED = 4,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_STOP_REASON_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_stop_reason;

/**
 * Where a private signing key is: the device key of a core, or the owner key of the tool (format
 * 15, Non-extractable device keys).
 */
typedef enum cpb_key_location {
    /**
     * The core or the tool holds the private key and signs itself; the key is a secret record.
     */
    CPB_KEY_IN_LIBRARY = 0,
    /**
     * A key store of the platform holds the key (secure element, TPM, security key); the library
     * asks the application for each signature with a signature request and never sees the private
     * key.
     */
    CPB_KEY_EXTERNAL = 1,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_KEY_LOCATION_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_key_location;

/**
 * Which key a signature request is for.
 */
typedef enum cpb_signing_key {
    /**
     * The device key of the core.
     */
    CPB_SIGNING_KEY_DEVICE = 0,
    /**
     * The owner key of the current epoch: it approves group states of that epoch only.
     */
    CPB_SIGNING_KEY_OWNER = 1,
    /**
     * The next owner key, kept apart: it signs only the group closure of the current epoch in
     * advance, when it is made, and the owner key update that reveals it (format 6.5, 6.6).
     */
    CPB_SIGNING_KEY_NEXT_OWNER = 2,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_SIGNING_KEY_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_signing_key;

/**
 * Why the host closed a bootstrapping code (format 8.1, 8.6).
 */
typedef enum cpb_code_close_reason {
    /**
     * The bootstrapping with the code succeeded.
     */
    CPB_CODE_USED = 0,
    /**
     * The time the host gave the code passed.
     */
    CPB_CODE_TIME_PASSED = 1,
    /**
     * A short bootstrapping code failed the checks the format allows (format 8.6); a person may
     * type it again.
     */
    CPB_CODE_FAILED_CHECKS = 2,
    /**
     * The application closed the code before its time (cpb_core_revoke_bootstrapping_code).
     */
    CPB_CODE_REVOKED = 3,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_CODE_CLOSE_REASON_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_code_close_reason;

/**
 * Why a window for a short bootstrapping code closed (format 8.6).
 */
typedef enum cpb_short_code_close_reason {
    /**
     * The bootstrapping succeeded.
     */
    CPB_SHORT_CODE_SUCCEEDED = 0,
    /**
     * The window's time passed.
     */
    CPB_SHORT_CODE_TIME_PASSED = 1,
    /**
     * CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW failed attempts in a row (suite 0x0005); a person may
     * open a new window with the same code.
     */
    CPB_SHORT_CODE_FAILURES_IN_A_ROW = 2,
    /**
     * CPB_MAX_SHORT_CODE_FAILURES failed attempts: the code is spent. A device that shows its code
     * issues a new one; a device whose code is printed is bootstrapped with a long bootstrapping
     * code.
     */
    CPB_SHORT_CODE_SPENT = 3,
    /**
     * The application closed the window before its time (cpb_core_close_short_code_window); the
     * counts of failed attempts stay as they are.
     */
    CPB_SHORT_CODE_CLOSED_EARLY = 4,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_SHORT_CODE_CLOSE_REASON_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_short_code_close_reason;

/**
 * Which side of a transfer the core is.
 */
typedef enum cpb_transfer_direction {
    /**
     * The core is the sender.
     */
    CPB_TRANSFER_OUTGOING = 0,
    /**
     * The core is the receiver.
     */
    CPB_TRANSFER_INCOMING = 1,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_TRANSFER_DIRECTION_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_transfer_direction;

/**
 * Why a transfer ended before its last packet (goal 3).
 */
typedef enum cpb_transfer_end_reason {
    /**
     * The core took a new group state.
     */
    CPB_TRANSFER_END_GROUP_STATE_CHANGED = 0,
    /**
     * The core's own session ended.
     */
    CPB_TRANSFER_END_SESSION_ENDED = 1,
    /**
     * The core took a newer session announcement of the other side.
     */
    CPB_TRANSFER_END_PEER_RESTARTED = 2,
    /**
     * The core holds evidence that the other side's key is copied (goal 8).
     */
    CPB_TRANSFER_END_PEER_KEY_COPIED = 3,
    /**
     * The group state certificate the core took revokes the other side's key (goal 8, format 6.7).
     */
    CPB_TRANSFER_END_PEER_KEY_REVOKED = 5,
    /**
     * The receiver raised its threshold over the transfer (goal 4).
     */
    CPB_TRANSFER_END_FORGOTTEN = 4,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_TRANSFER_END_REASON_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_transfer_end_reason;

/**
 * A record the core or the tool keeps in nonvolatile memory. The application stores the bytes as
 * they are, on this device only and never in a backup, and gives them back with load_record at the
 * next start. The bytes begin with the kind and the version of the form of the record.
 */
typedef enum cpb_record_kind {
    /**
     * The private and public key of the device (assumption 3).
     */
    CPB_RECORD_DEVICE_KEY = 1,
    /**
     * The boot count and the random seed, the state of the generator from which each startup seeds
     * its own (assumptions 4, 5 and 10, format 7.3 and 15). Secret. Written with the next boot
     * count before the session is announced, and with the same boot count when the core needs a
     * random value earlier in a startup.
     */
    CPB_RECORD_BOOT_COUNT_AND_SEED = 2,
    /**
     * The cipher suite and the Group (owner key and epoch) the device holds (format 13.3).
     */
    CPB_RECORD_GROUP = 3,
    /**
     * The signed group state last accepted (assumptions 5 and 6).
     */
    CPB_RECORD_GROUP_STATE = 4,
    /**
     * The device's own line of that group state, with its display name and salt.
     */
    CPB_RECORD_OWN_LINE = 5,
    /**
     * The line of the host of that group state.
     */
    CPB_RECORD_HOST_LINE = 6,
    /**
     * The host number and the hash of the last group state certificate accepted (assumption 5,
     * format 6.7).
     */
    CPB_RECORD_CERTIFICATE_NUMBER = 7,
    /**
     * The number of the group state the device was shown in bootstrapping (goal 2).
     */
    CPB_RECORD_SHOWN_GROUP_STATE = 8,
    /**
     * Copied key evidence about one device, held until it is passed to the host; the host keeps it
     * while the device is in the group (goal 8). The index is the slot.
     */
    CPB_RECORD_COPIED_KEY_EVIDENCE = 9,
    /**
     * The key reference of a device whose key is copied, kept after the evidence is passed to the
     * host (goal 8). The index is the slot.
     */
    CPB_RECORD_COPIED_KEY_REFERENCE = 10,
    /**
     * That the device took an update unavailable packet (assumption 5, format 9.8).
     */
    CPB_RECORD_UPDATE_UNAVAILABLE = 11,
    /**
     * That the group owner removed the device (assumption 5: that it has stopped; format 7.4, 9.7).
     */
    CPB_RECORD_REMOVED = 26,
    /**
     * New device: the registration of its short bootstrapping code, the salt and iterations and w0
     * and L, or Q_PW with SESPAKE; not the code (format 8.6).
     */
    CPB_RECORD_SHORT_CODE_REGISTRATION = 27,
    /**
     * New device: its counts of failed attempts with the short bootstrapping code, written before
     * each attempt (format 8.6).
     */
    CPB_RECORD_SHORT_CODE_FAILURES = 28,
    /**
     * Tool: the private next owner key, which the application keeps apart from the current one
     * (format 6.5).
     */
    CPB_RECORD_NEXT_OWNER_KEY = 29,
    /**
     * The group closure the device took. A group member has stopped; the host brings group members
     * that fell behind to its epoch and gives it to them (assumption 5, goal 10, format 6.6).
     */
    CPB_RECORD_GROUP_CLOSURE = 12,
    /**
     * Host: the full group state it hosts (format 6.4).
     */
    CPB_RECORD_FULL_GROUP_STATE = 13,
    /**
     * Host: the last group state certificate it issued, with its suspensions and key revocations,
     * written before it is sent (assumption 5).
     */
    CPB_RECORD_GROUP_STATE_CERTIFICATE = 15,
    /**
     * Host: one owner key update it keeps; the index is the epoch it leaves (format 13.3).
     */
    CPB_RECORD_OWNER_KEY_UPDATE = 16,
    /**
     * Host: the epoch of the oldest owner key update it keeps (assumption 5, format 13.3).
     */
    CPB_RECORD_OLDEST_KEPT_EPOCH = 17,
    /**
     * Host: the Group of an epoch in which it has been the host; the index is the epoch (format
     * 13.3).
     */
    CPB_RECORD_HOSTED_GROUP = 18,
    /**
     * Host: an admission request it holds for the tool; the index is the slot (format 8.5).
     */
    CPB_RECORD_ADMISSION_REQUEST = 19,
    /**
     * Tool: the private owner key of the current epoch (goals, System Components).
     */
    CPB_RECORD_OWNER_KEY = 20,
    /**
     * Tool: the cipher suite, the Group and the last group state number it approved (assumption 1).
     */
    CPB_RECORD_TOOL_GROUP = 21,
    /**
     * Tool: with index 0, its current group state, the one it last approved or released; with index
     * 1, the alternate group state it keeps until the group owner releases it (format 6.1).
     */
    CPB_RECORD_TOOL_GROUP_STATE = 22,
    /**
     * Tool: one owner key update; the index is the epoch it leaves. The tool keeps every one from
     * epoch 0, to send them to a former host and with the group closure, checked by its own hash
     * (format 11).
     */
    CPB_RECORD_TOOL_OWNER_KEY_UPDATE = 23,
    /**
     * Tool: the hash with which it checks the owner key updates it gets back from the application.
     */
    CPB_RECORD_TOOL_OWNER_KEY_UPDATES_HASH = 24,
    /**
     * Tool: its random seed, written at each startup before the tool makes any key or random value
     * (format 15). Secret.
     */
    CPB_RECORD_TOOL_RANDOM_SEED = 30,
    /**
     * Tool: the group closure of the current epoch, approved in advance with the next owner key
     * when that key was made (format 6.6).
     */
    CPB_RECORD_TOOL_GROUP_CLOSURE = 25,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_RECORD_KIND_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_record_kind;

/**
 * What the application does with a record.
 */
typedef enum cpb_store_operation {
    /**
     * Write the bytes, replacing the record of the same kind and index.
     */
    CPB_STORE_WRITE = 0,
    /**
     * Delete the record of that kind and index.
     */
    CPB_STORE_DELETE = 1,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_STORE_OPERATION_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_store_operation;

/**
 * What the core reports to the application.
 */
typedef enum cpb_event_kind {
    /**
     * A new session began and was announced; transfers of the previous session ended.
     */
    CPB_EVENT_SESSION_STARTED = 0,
    /**
     * The core holds a group state certificate in this session and may send transfers (goal 9).
     */
    CPB_EVENT_READY = 1,
    /**
     * The core accepted a newer group state: number, epoch, role, own display name and the group's
     * display name.
     */
    CPB_EVENT_GROUP_STATE_ACCEPTED = 2,
    /**
     * The core moved to the next epoch by an owner key update (goal 10).
     */
    CPB_EVENT_EPOCH_CHANGED = 3,
    /**
     * A session of a device linked by a permission, or of the host, is now held; transfers with it
     * can begin.
     */
    CPB_EVENT_PEER_SESSION_STARTED = 4,
    /**
     * The display name of a device the core exchanges packets with, checked against the hash in its
     * line.
     */
    CPB_EVENT_PEER_DISPLAY_NAME = 5,
    /**
     * A setup packet was accepted: sender, transfer number, length and application protocol (goal
     * 3).
     */
    CPB_EVENT_TRANSFER_OPENED = 6,
    /**
     * A data packet was accepted: packet number, end-of-transfer flag and payload (goal 3).
     */
    CPB_EVENT_PACKET_ACCEPTED = 7,
    /**
     * A transfer ended before its last packet; the application starts it again (goal 3).
     */
    CPB_EVENT_TRANSFER_ENDED = 8,
    /**
     * A group state certificate suspended or released a group member, this device included (goal
     * 9).
     */
    CPB_EVENT_SUSPENSION_CHANGED = 9,
    /**
     * The core took and checked evidence that the key of its host or of a device it exchanges
     * packets with is copied, passed it to the host and keeps only a reference: it deals with that
     * device no more (goal 8, format 7.3).
     */
    CPB_EVENT_COPIED_KEY_EVIDENCE = 10,
    /**
     * The core takes no further step in this group; the reason says why, among them that the group
     * owner removed it (goals 2, 8 and 10).
     */
    CPB_EVENT_STOPPED = 11,
    /**
     * A packet key reached its limit of failed packets and was dropped (format 9.10).
     */
    CPB_EVENT_KEY_DROPPED = 12,
    /**
     * New device: bootstrapping succeeded; the device knows the group and waits for a group state
     * that names it (goal 2).
     */
    CPB_EVENT_BOOTSTRAPPED = 13,
    /**
     * Host: a new device was bootstrapped and its admission request waits for the tool (format
     * 8.5).
     */
    CPB_EVENT_ADMISSION_REQUEST_HELD = 14,
    /**
     * Host: a bootstrapping code closed; the detail names the code and says why: used, its time
     * passed, a short code failed its checks, or the application revoked it (format 8.1, 8.6).
     */
    CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED = 15,
    /**
     * A group state names this device as host, and its limits cannot hold the group. The core does
     * not certify that group state, so no group member accepts it (goal 2) and the group stays on
     * the earlier one, as while a host is unavailable (goal 5).
     */
    CPB_EVENT_HOST_NEEDS_MEMORY = 16,
    /**
     * A group state certificate revoked the key of another device or no longer revokes it: while it
     * is revoked, the core deals with that device as with a suspended one (goal 8, format 6.7).
     */
    CPB_EVENT_KEY_REVOCATION_CHANGED = 18,
    /**
     * New device: an attempt with its short bootstrapping code failed; the detail gives the counts
     * (format 8.6).
     */
    CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED = 19,
    /**
     * New device: the window for its short bootstrapping code closed; the detail says why (format
     * 8.6).
     */
    CPB_EVENT_SHORT_CODE_WINDOW_CLOSED = 20,
    /**
     * Former host: the tool sent a newer group state that names another host, or the core took a
     * HostLine whose group state names another host (format 7.4), and the core stopped being the
     * host at once, as D-Bus tells a connection with NameLost. It bootstraps no device, issues no
     * group state certificate, and answers the tool with an empty list. If the group state names
     * the device, the core goes on as a group member; if not, CPB_EVENT_STOPPED follows with
     * CPB_STOP_REMOVED (format 11).
     */
    CPB_EVENT_HOST_LOST = 21,
    /**
     * Host: the core took the group closure of the group state it hosts. It does not stop: from
     * then on, also after a restart, it only brings group members that fell behind to the epoch of
     * the group closure and gives them the group closure; it takes no group state, HostLine or
     * packet, and every function that would send a transfer, bootstrap a device or issue a group
     * state certificate returns CPB_STATUS_GROUP_CLOSED (goal 10, format 6.6).
     */
    CPB_EVENT_GROUP_CLOSED = 22,
    /**
     * The core can take more data packets of an outgoing transfer: after it was opened, and after
     * CPB_STATUS_BLOCKED once the queue has room (flow control as in QUIC).
     */
    CPB_EVENT_TRANSFER_WRITABLE = 17,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_EVENT_KIND_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_event_kind;

/**
 * What the tool reports to the application.
 */
typedef enum cpb_tool_event_kind {
    /**
     * The draft was approved and signed; its owner request waits for the host's session, or, for an
     * alternate group state, for its release.
     */
    CPB_TOOL_EVENT_GROUP_STATE_APPROVED = 0,
    /**
     * An owner key update was approved and confirmed; a new epoch began.
     */
    CPB_TOOL_EVENT_EPOCH_STARTED = 1,
    /**
     * The host answered an owner request (format 11.4).
     */
    CPB_TOOL_EVENT_REQUEST_ANSWERED = 2,
    /**
     * The host gave the tool a device it bootstrapped (format 8.5).
     */
    CPB_TOOL_EVENT_ADMISSION_REQUEST = 3,
    /**
     * The group closure approved in advance is queued for the host and for all devices.
     */
    CPB_TOOL_EVENT_GROUP_CLOSURE_READY = 4,
    /**
     * The tool needs the owner key updates from the epoch in the event up to the current one, to
     * send them to a former host or with the group closure: the application gives them back with
     * cpb_tool_give_owner_key_update, in order (format 11).
     */
    CPB_TOOL_EVENT_OWNER_KEY_UPDATES_WANTED = 6,
    /**
     * The owner key of the epoch in the event, which has ended, could not be erased from its
     * external store (CPB_STATUS_KEY_NOT_ERASED). The application tells the group owner (format
     * 11).
     */
    CPB_TOOL_EVENT_OWNER_KEY_NOT_ERASED = 5,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_TOOL_EVENT_KIND_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_tool_event_kind;

/**
 * What a draft of a group state becomes.
 */
typedef enum cpb_draft_kind {
    /**
     * The next group state.
     */
    CPB_DRAFT_NEXT = 0,
    /**
     * An alternate group state with another host, approved in advance: the tool keeps it, and sends
     * it only when the group owner releases it (cpb_tool_release_alternate_group_state) (goal 10,
     * format 6.1).
     */
    CPB_DRAFT_ALTERNATE = 1,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_DRAFT_KIND_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_draft_kind;

/* ------------------------------------------------------------ opaque objects */

/**
 * The state of one CPB logical device in one group. It lives in memory the application gives to
 * cpb_core_init.
 */
typedef struct cpb_core cpb_core;

/**
 * The state of the group owner's tool for one group. It lives in memory the application gives to
 * cpb_tool_init.
 */
typedef struct cpb_tool cpb_tool;

/* ---------------------------------------------------------------- structures */

/**
 * A byte string the core or the tool lends to the application. The bytes stay valid until the next
 * call into the same object.
 */
typedef struct cpb_bytes {
    /**
     * The first byte, or NULL when length is 0.
     */
    const uint8_t *bytes;
    /**
     * The number of bytes.
     */
    size_t length;
} cpb_bytes;

/**
 * The lengths of the cipher suite in bytes (format 4.2), so that no application writes them in its
 * code. A new cipher suite changes them without changing the interface.
 */
typedef struct cpb_suite_lengths {
    /**
     * sizeof(cpb_suite_lengths), set by the caller.
     */
    uint32_t struct_size;
    /**
     * Nkd.
     */
    uint32_t device_public_key;
    /**
     * Nsd.
     */
    uint32_t device_signature;
    /**
     * Nko.
     */
    uint32_t owner_public_key;
    /**
     * Nso.
     */
    uint32_t owner_signature;
    /**
     * Nh.
     */
    uint32_t hash;
    /**
     * Decimal digits of a short bootstrapping code: 8, or 11 in suite 0x0005; 0 where the suite
     * defines none (format 8.6).
     */
    uint32_t short_code_digits;
} cpb_suite_lengths;

/**
 * A key reference: the hash of a device's public key (format 10.4). Inside the interface a device
 * is named by its key reference.
 */
typedef struct cpb_key_reference {
    /**
     * Nh of the cipher suite; at most CPB_MAX_HASH_LENGTH.
     */
    uint8_t length;
    /**
     * The hash.
     */
    uint8_t bytes[CPB_MAX_HASH_LENGTH];
} cpb_key_reference;

/**
 * An address of the transport, as the application gives it with a message. The core keeps it as
 * bytes and does not read it.
 */
typedef struct cpb_transport_address {
    /**
     * The number of bytes used; 0 for none.
     */
    uint8_t length;
    /**
     * The address.
     */
    uint8_t bytes[CPB_MAX_TRANSPORT_ADDRESS_LENGTH];
} cpb_transport_address;

/**
 * Where an output message goes.
 */
typedef struct cpb_destination {
    /**
     * All devices, one device, or a reply.
     */
    cpb_destination_kind kind;
    /**
     * For CPB_DESTINATION_DEVICE: the device.
     */
    cpb_key_reference device;
    /**
     * The address the device's last message, or the message being answered, came from; empty if
     * none.
     */
    cpb_transport_address transport_address;
} cpb_destination;

/**
 * One part of a message to send. A message longer than the core lends at once comes in parts, in
 * order, each with the offset of its first byte.
 */
typedef struct cpb_transmit {
    /**
     * sizeof(cpb_transmit), set by the caller.
     */
    uint32_t struct_size;
    /**
     * Where the message goes.
     */
    cpb_destination destination;
    /**
     * The length of the whole message, as the transport delivers it (format 12).
     */
    uint64_t message_length;
    /**
     * The position of this part in the message.
     */
    uint64_t offset;
    /**
     * The bytes of this part.
     */
    cpb_bytes part;
} cpb_transmit;

/**
 * One part of a record to write, or a record to delete. The application confirms each record, after
 * its last part, with the confirm_store function of the same object.
 */
typedef struct cpb_store {
    /**
     * sizeof(cpb_store), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The number to confirm the record with.
     */
    uint32_t store_id;
    /**
     * Write or delete.
     */
    cpb_store_operation operation;
    /**
     * The record holds a private key or a random seed; the application seals it, for example with a
     * key of the platform that never leaves it.
     */
    bool secret;
    /**
     * The version of the form of the record, which its bytes also begin with; for the application's
     * information only.
     */
    uint16_t record_version;
    /**
     * What the record is.
     */
    cpb_record_kind record_kind;
    /**
     * Which record of that kind: an epoch, a slot, or 0.
     */
    uint32_t record_index;
    /**
     * The length of the whole record.
     */
    uint64_t record_length;
    /**
     * The position of this part in the record.
     */
    uint64_t offset;
    /**
     * The bytes of this part.
     */
    cpb_bytes part;
} cpb_store;

/**
 * What happened and why. Every error a function returns, and every message the core discards, has
 * one.
 */
typedef struct cpb_log_record {
    /**
     * sizeof(cpb_log_record), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The weight of the record.
     */
    cpb_log_level level;
    /**
     * The status the call returned, or CPB_STATUS_DISCARDED.
     */
    cpb_status status;
    /**
     * The rule of the specification involved.
     */
    cpb_check check;
    /**
     * The document and section of the rule, as static text such as "format 9.10".
     */
    const char *section;
    /**
     * The kind of the message involved, or 0.
     */
    cpb_message_kind message_kind;
    /**
     * The kind of the packet involved, or 0.
     */
    cpb_packet_kind packet_kind;
    /**
     * The device involved; length 0 if none.
     */
    cpb_key_reference device;
    /**
     * The transfer number involved, or 0.
     */
    uint32_t transfer_number;
    /**
     * The packet number involved, or 0.
     */
    uint32_t packet_number;
    /**
     * The code of the failure underneath, such as the code the application gave to confirm_store; 0
     * if none.
     */
    int32_t underlying_code;
    /**
     * The place in the source of the library that made the record, as static text; never personal
     * data.
     */
    const char *source_location;
    /**
     * Log records dropped since the one polled before, because the queue was full.
     */
    uint32_t dropped_before;
    /**
     * The time of the call, in milliseconds of the application's monotonic clock.
     */
    uint64_t time;
    /**
     * The mode in force when the record was made: RELEASE or DEBUG.
     */
    cpb_diagnostics_mode diagnostics;
} cpb_log_record;

/**
 * How much the core can hold. cpb_core_memory_size computes the memory from these numbers and the
 * cipher suites, so that the core never allocates.
 */
typedef struct cpb_core_limits {
    /**
     * Devices whose sessions the core holds at once: those a permission links it with, and the
     * host.
     */
    uint32_t max_peers;
    /**
     * Transfers open at once, sent and received together.
     */
    uint32_t max_open_transfers;
    /**
     * Outgoing data packets the core holds before the application polls them; past it
     * cpb_core_send_data returns CPB_STATUS_BLOCKED.
     */
    uint32_t max_queued_packets;
    /**
     * Packet numbers per received transfer the core remembers above its threshold; past them it
     * raises the threshold (goal 4).
     */
    uint32_t receive_window;
    /**
     * The most group members of a group the core can host; 0 if the device never hosts.
     */
    uint32_t max_hosted_members;
    /**
     * Host: owner key updates it keeps (format 13.3); CPB_DEFAULT_KEPT_OWNER_KEY_UPDATES unless the
     * build chooses otherwise.
     */
    uint32_t kept_owner_key_updates;
    /**
     * Host: Groups of earlier epochs it keeps, to serve members of those epochs (format 13.3).
     */
    uint32_t max_hosted_epochs;
    /**
     * Host: admission requests it holds for the tool (format 8.5).
     */
    uint32_t max_admission_requests;
    /**
     * Bootstrapping codes open at once.
     */
    uint32_t max_bootstrapping_codes;
    /**
     * Copied key evidence or references the core holds.
     */
    uint32_t max_copied_keys;
    /**
     * The longest part of a message or record the core lends at once.
     */
    uint32_t max_message_part;
    /**
     * Messages, records and events waiting to be polled.
     */
    uint32_t max_queued_outputs;
    /**
     * Log records waiting to be polled; the oldest are dropped first, and the next record says how
     * many.
     */
    uint32_t max_log_records;
    /**
     * Transport addresses the core remembers per device, most recent first; at least 1.
     */
    uint32_t max_addresses_per_peer;
} cpb_core_limits;

/**
 * The configuration of a core.
 */
typedef struct cpb_core_config {
    /**
     * sizeof(cpb_core_config), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The cipher suites the device supports (format 4.11).
     */
    const cpb_cipher_suite *cipher_suites;
    /**
     * The number of entries of cipher_suites.
     */
    uint32_t cipher_suite_count;
    /**
     * How much the core can hold.
     */
    cpb_core_limits limits;
    /**
     * Where the private key of the device is.
     */
    cpb_key_location device_key_location;
    /**
     * Data packets the core accepts in a transfer of an application protocol without its own limit
     * (goal 4).
     */
    uint32_t default_receive_limit;
} cpb_core_config;

/**
 * What crosses outside the bus when a group is created: the cipher suite and the Group (goals,
 * assumption 9; format 11.1). The tool gives it; the device that hosts the first group state takes
 * it.
 */
typedef struct cpb_group_binding {
    /**
     * The cipher suite of the group.
     */
    cpb_cipher_suite cipher_suite;
    /**
     * The public owner key of epoch 0, Nko bytes: lent by the tool when cpb_tool_get_group fills
     * the structure, the application's own bytes when it gives the structure to
     * cpb_core_bind_group.
     */
    cpb_bytes owner_key;
    /**
     * The hash of the next owner key, Nh bytes, lent or given as owner_key is (format 5, 6.5).
     */
    cpb_bytes next_owner_key_hash;
    /**
     * The epoch: 0 at creation.
     */
    uint16_t epoch;
} cpb_group_binding;

/**
 * What the core holds, for the application to show.
 */
typedef struct cpb_core_state {
    /**
     * sizeof(cpb_core_state), set by the caller.
     */
    uint32_t struct_size;
    /**
     * What the core is in its group.
     */
    cpb_role role;
    /**
     * Why it stopped, if it did.
     */
    cpb_stop_reason stop_reason;
    /**
     * The cipher suite of the group, or 0.
     */
    cpb_cipher_suite cipher_suite;
    /**
     * The epoch the core holds.
     */
    uint16_t epoch;
    /**
     * The number of the group state the core holds.
     */
    uint32_t group_state_number;
    /**
     * The host number of the group state certificate it holds.
     */
    uint32_t host_number;
    /**
     * The boot count of the current session.
     */
    uint32_t boot_count;
    /**
     * Holds a group state certificate in this session (goal 9).
     */
    bool ready;
    /**
     * The host suspended this device's outgoing transfers (goal 9).
     */
    bool suspended;
    /**
     * This device.
     */
    cpb_key_reference device;
    /**
     * Grows by one with every event that changes anything this structure or cpb_core_get_peer
     * shows.
     */
    uint64_t state_version;
    /**
     * The devices whose sessions the core holds now; cpb_core_get_peer gives each.
     */
    uint32_t peer_count;
} cpb_core_state;

/**
 * What the core holds about one device whose session it holds: a device a permission links it with,
 * or the host.
 */
typedef struct cpb_peer_state {
    /**
     * sizeof(cpb_peer_state), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The device.
     */
    cpb_key_reference device;
    /**
     * It is the host of the group state the core holds.
     */
    bool is_host;
    /**
     * The group state permits this device to send transfers to it.
     */
    bool may_send_to;
    /**
     * The group state permits it to send transfers to this device.
     */
    bool may_receive_from;
    /**
     * The group state certificate the core holds suspends it.
     */
    bool suspended;
    /**
     * The group state certificate the core holds revokes its key: held back while the host keeps
     * the revocation.
     */
    bool key_revoked;
    /**
     * The core checked evidence that its key is copied and deals with it no more.
     */
    bool key_copied;
    /**
     * Its display name, once checked against the hash in its line; empty before.
     */
    cpb_bytes display_name;
    /**
     * The boot count of its session the core holds.
     */
    uint32_t boot_count;
    /**
     * The time the core last accepted a message from it, in milliseconds of the monotonic clock.
     */
    uint64_t last_received;
    /**
     * Transport addresses the core remembers for it; cpb_core_get_peer_address gives each.
     */
    uint32_t address_count;
} cpb_peer_state;

/**
 * A transfer, named by the other side, the direction and the transfer number (format 9.5).
 */
typedef struct cpb_transfer {
    /**
     * The receiver of an outgoing transfer, or the sender of an incoming one.
     */
    cpb_key_reference peer;
    /**
     * Outgoing or incoming.
     */
    cpb_transfer_direction direction;
    /**
     * The transfer number of the setup packet.
     */
    uint32_t transfer_number;
} cpb_transfer;

/**
 * Detail of CPB_EVENT_TRANSFER_OPENED.
 */
typedef struct cpb_event_transfer_opened {
    /**
     * The transfer.
     */
    cpb_transfer transfer;
    /**
     * The most data packets the sender declared.
     */
    uint32_t max_transfer_length;
    /**
     * The most data packets this core accepts in it (goal 4).
     */
    uint32_t receive_limit;
    /**
     * The application protocol number; the bus does not interpret it.
     */
    uint16_t application_protocol;
} cpb_event_transfer_opened;

/**
 * Detail of CPB_EVENT_PACKET_ACCEPTED.
 */
typedef struct cpb_event_packet_accepted {
    /**
     * The transfer.
     */
    cpb_transfer transfer;
    /**
     * The packet number, from 1.
     */
    uint32_t packet_number;
    /**
     * The sender marked this packet the last one.
     */
    bool end_of_transfer;
    /**
     * The payload, at most CPB_MAX_PAYLOAD_LENGTH bytes.
     */
    cpb_bytes payload;
} cpb_event_packet_accepted;

/**
 * Detail of CPB_EVENT_TRANSFER_WRITABLE.
 */
typedef struct cpb_event_transfer_writable {
    /**
     * The outgoing transfer.
     */
    cpb_transfer transfer;
    /**
     * Data packets the core takes now without CPB_STATUS_BLOCKED.
     */
    uint32_t writable_packets;
    /**
     * The lowest packet number not yet sent, from 1.
     */
    uint32_t next_packet_number;
} cpb_event_transfer_writable;

/**
 * Detail of CPB_EVENT_TRANSFER_ENDED.
 */
typedef struct cpb_event_transfer_ended {
    /**
     * The transfer.
     */
    cpb_transfer transfer;
    /**
     * Why it ended.
     */
    cpb_transfer_end_reason reason;
} cpb_event_transfer_ended;

/**
 * Detail of CPB_EVENT_GROUP_STATE_ACCEPTED and CPB_EVENT_EPOCH_CHANGED.
 */
typedef struct cpb_event_group_state {
    /**
     * The epoch.
     */
    uint16_t epoch;
    /**
     * The group state number.
     */
    uint32_t group_state_number;
    /**
     * What the core is in this group state.
     */
    cpb_role role;
    /**
     * The device's display name, UTF-8.
     */
    cpb_bytes own_display_name;
    /**
     * The group's display name, UTF-8.
     */
    cpb_bytes group_display_name;
} cpb_event_group_state;

/**
 * Detail of the events about one other device: a peer session, a display name, a suspension, copied
 * key evidence, a dropped key.
 */
typedef struct cpb_event_device {
    /**
     * The device.
     */
    cpb_key_reference device;
    /**
     * Its display name, for CPB_EVENT_PEER_DISPLAY_NAME; empty otherwise.
     */
    cpb_bytes display_name;
    /**
     * For CPB_EVENT_SUSPENSION_CHANGED and CPB_EVENT_KEY_REVOCATION_CHANGED: whether it is now
     * suspended, or its key revoked.
     */
    bool suspended;
} cpb_event_device;

/**
 * Detail of CPB_EVENT_STOPPED.
 */
typedef struct cpb_event_stopped {
    /**
     * Why the core stopped.
     */
    cpb_stop_reason reason;
} cpb_event_stopped;

/**
 * Detail of the bootstrapping events.
 */
typedef struct cpb_event_bootstrapping {
    /**
     * The other side: the host for a new device, the new device for a host.
     */
    cpb_key_reference device;
    /**
     * The code number of the bootstrapping code (format 8.2).
     */
    cpb_bytes code_number;
    /**
     * The name the new device proposed, for CPB_EVENT_ADMISSION_REQUEST_HELD.
     */
    cpb_bytes proposed_display_name;
    /**
     * For CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED: the number the host gave the code when it issued,
     * accepted or took it.
     */
    uint32_t code_id;
    /**
     * For CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED: why.
     */
    cpb_code_close_reason close_reason;
} cpb_event_bootstrapping;

/**
 * Detail of the events of a short bootstrapping code.
 */
typedef struct cpb_event_short_code {
    /**
     * Failed attempts with this code; at CPB_MAX_SHORT_CODE_FAILURES it is spent.
     */
    uint32_t failures;
    /**
     * Failed attempts in a row in this window (suite 0x0005).
     */
    uint32_t failures_in_a_row;
    /**
     * For CPB_EVENT_SHORT_CODE_WINDOW_CLOSED: why.
     */
    cpb_short_code_close_reason close_reason;
} cpb_event_short_code;

/**
 * The detail of an event; the kind of the event says which member is valid.
 */
typedef union cpb_event_detail {
    /**
     * For CPB_EVENT_TRANSFER_OPENED.
     */
    cpb_event_transfer_opened transfer_opened;
    /**
     * For CPB_EVENT_PACKET_ACCEPTED.
     */
    cpb_event_packet_accepted packet_accepted;
    /**
     * For CPB_EVENT_TRANSFER_WRITABLE.
     */
    cpb_event_transfer_writable transfer_writable;
    /**
     * For CPB_EVENT_TRANSFER_ENDED.
     */
    cpb_event_transfer_ended transfer_ended;
    /**
     * For CPB_EVENT_GROUP_STATE_ACCEPTED and CPB_EVENT_EPOCH_CHANGED.
     */
    cpb_event_group_state group_state;
    /**
     * For the events about one other device.
     */
    cpb_event_device device;
    /**
     * For CPB_EVENT_STOPPED.
     */
    cpb_event_stopped stopped;
    /**
     * For the bootstrapping events.
     */
    cpb_event_bootstrapping bootstrapping;
    /**
     * For the events of a short bootstrapping code.
     */
    cpb_event_short_code short_code;
} cpb_event_detail;

/**
 * One event of the core.
 */
typedef struct cpb_event {
    /**
     * sizeof(cpb_event), set by the caller.
     */
    uint32_t struct_size;
    /**
     * What happened.
     */
    cpb_event_kind kind;
    /**
     * The state_version of cpb_core_state after this event: the snapshot the application reads with
     * cpb_core_get_state includes this change and every one before it.
     */
    uint64_t state_version;
    /**
     * The detail of that kind.
     */
    cpb_event_detail detail;
} cpb_event;

/**
 * A signature the core needs from a device key, or the tool from an owner key, held outside the
 * library (CPB_KEY_EXTERNAL). The application answers it with supply_signature or
 * cancel_signature_request of the same object, at any later time; the core goes on with everything
 * else meanwhile.
 */
typedef struct cpb_signature_request {
    /**
     * sizeof(cpb_signature_request), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The number to give the signature back with.
     */
    uint32_t request_id;
    /**
     * The suite whose device signature algorithm to use (format 4.9).
     */
    cpb_cipher_suite cipher_suite;
    /**
     * Which key signs.
     */
    cpb_signing_key signing_key;
    /**
     * The public key that signs, so that the application finds the private key in its key store.
     */
    cpb_bytes public_key;
    /**
     * The message the signature is for, so that the application can say in its own words what is
     * signed.
     */
    cpb_message_kind message_kind;
    /**
     * The same in short static English text, such as "announce a new session of this device".
     */
    const char *purpose;
    /**
     * The SignatureContent to sign, or for a new device announcement the content of format 8.2.
     */
    cpb_bytes signed_content;
} cpb_signature_request;

/**
 * An owner key held outside the library (CPB_KEY_EXTERNAL) that the tool asks the application to
 * delete from its key store, because the epoch of the key has ended (format 11). The application
 * answers with cpb_tool_confirm_key_erasure.
 */
typedef struct cpb_key_erasure_request {
    /**
     * sizeof(cpb_key_erasure_request), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The number to answer with.
     */
    uint32_t request_id;
    /**
     * The epoch the key was the owner key of.
     */
    uint16_t epoch;
    /**
     * Its public key, so that the application finds the private key in its key store.
     */
    cpb_bytes public_key;
} cpb_key_erasure_request;

/**
 * The configuration of a tool.
 */
typedef struct cpb_tool_config {
    /**
     * sizeof(cpb_tool_config), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The cipher suite of the group.
     */
    cpb_cipher_suite cipher_suite;
    /**
     * Where the private owner key is.
     */
    cpb_key_location owner_key_location;
    /**
     * The most group members of the group; at most CPB_MAX_MEMBERS.
     */
    uint32_t max_members;
    /**
     * The longest part of a message or record the tool lends at once.
     */
    uint32_t max_message_part;
    /**
     * Messages, records and events waiting to be polled.
     */
    uint32_t max_queued_outputs;
    /**
     * Log records waiting to be polled.
     */
    uint32_t max_log_records;
} cpb_tool_config;

/**
 * Detail of CPB_TOOL_EVENT_ADMISSION_REQUEST: a device the host bootstrapped (format 8.5).
 */
typedef struct cpb_tool_admission_request {
    /**
     * The key reference of the new device.
     */
    cpb_key_reference device;
    /**
     * Its public key, to give to cpb_tool_draft_add_member.
     */
    cpb_bytes device_key;
    /**
     * The name it proposed; it decides nothing.
     */
    cpb_bytes proposed_display_name;
    /**
     * The code number of its bootstrapping code.
     */
    cpb_bytes code_number;
} cpb_tool_admission_request;

/**
 * One event of the tool.
 */
typedef struct cpb_tool_event {
    /**
     * sizeof(cpb_tool_event), set by the caller.
     */
    uint32_t struct_size;
    /**
     * What happened.
     */
    cpb_tool_event_kind kind;
    /**
     * The epoch it happened in.
     */
    uint16_t epoch;
    /**
     * The group state number involved, or 0.
     */
    uint32_t group_state_number;
    /**
     * For CPB_TOOL_EVENT_ADMISSION_REQUEST.
     */
    cpb_tool_admission_request admission_request;
} cpb_tool_event;

/* ------------------------------------- Common definitions ------------------------------------- */

/**
 * Version, status codes, diagnostics and the types that the core and the tool share.
 */

/**
 * The version of the interface the library was built with: the major version shifted by
 * CPB_API_VERSION_MAJOR_SHIFT, the minor version shifted by CPB_API_VERSION_MINOR_SHIFT, and the
 * patch number, combined; CPB_API_VERSION is the same value for the header. An application compares
 * the major version with CPB_API_VERSION_MAJOR at start. Thread-safe: may be called from any thread
 * at any time.
 */
uint32_t cpb_api_version(void);

/**
 * The parts of the interface this build of the library has, as a set of cpb_build_feature bits. A
 * function of a part left out returns CPB_STATUS_NOT_BUILT. Thread-safe: may be called from any
 * thread at any time.
 */
uint32_t cpb_build_features(void);

/**
 * Copies the lengths of a cipher suite this build supports; CPB_STATUS_UNSUPPORTED_CIPHER_SUITE for
 * another. Thread-safe: may be called from any thread at any time.
 *
 * @param cipher_suite The cipher suite.
 * @param lengths Receives the lengths.
 */
cpb_status cpb_get_suite_lengths(cpb_cipher_suite cipher_suite, cpb_suite_lengths *lengths);

/**
 * What the application can do about a status. The class of a status never changes within a major
 * version of the interface. Thread-safe: may be called from any thread at any time.
 *
 * @param status The status.
 */
cpb_error_class cpb_status_class(cpb_status status);

/**
 * A short polite message for a status, as static English text, for people. Thread-safe: may be
 * called from any thread at any time.
 *
 * @param status The status.
 */
const char *cpb_status_text(cpb_status status);

/**
 * Writes a description of a log record for people, NUL-terminated. In release mode it is the short
 * message of the status; in debug mode the cause follows under it: status, check, section and
 * underlying code. Thread-safe: may be called from any thread at any time.
 *
 * @param record The record.
 * @param text The buffer for the text.
 * @param capacity The size of the buffer in bytes.
 * @param length Receives the length of the text without the NUL, or the size needed if the buffer
 *     is too small.
 */
cpb_status cpb_describe_log_record(
    const cpb_log_record *record,
    char *text,
    size_t capacity,
    size_t *length);

/* ----------------------------------- The CPB logical device ----------------------------------- */

/**
 * One core per device and group: a group member, the host, or a new device in bootstrapping. The
 * role follows from the group state the core holds.
 */

/**
 * Computes the memory a core with this configuration needs. The application allocates it, aligned
 * to CPB_MEMORY_ALIGNMENT, and keeps it for the life of the core. Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param config The configuration.
 * @param size Receives the size in bytes.
 */
cpb_status cpb_core_memory_size(const cpb_core_config *config, size_t *size);

/**
 * Makes a core in the given memory. The core holds nothing of a group yet; the application loads
 * its records and starts a session. Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param core Receives the core, which lives in memory.
 * @param memory The memory, at least the size cpb_core_memory_size returned.
 * @param memory_size The size of memory in bytes.
 * @param config The same configuration as given to cpb_core_memory_size.
 */
cpb_status cpb_core_init(
    cpb_core **core,
    void *memory,
    size_t memory_size,
    const cpb_core_config *config);

/**
 * Overwrites with zeros everything the core holds in the memory given to cpb_core_init: keys,
 * secrets, sessions and the state of its random generator, with writes the compiler may not remove.
 * It leaves only a mark, by which every later call on the core returns CPB_STATUS_WRONG_STATE; the
 * application may then free or reuse the memory. The records in nonvolatile memory are the
 * application's, which deletes them itself. Not thread-safe: call it for one object from one thread
 * at a time.
 *
 * @param core The core.
 */
cpb_status cpb_core_wipe(cpb_core *core);

/**
 * Chooses how much of the cause an error description shows. The default follows the build of the
 * library; this call is the one way to override it, at any time. Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param core The core.
 * @param mode The mode.
 */
cpb_status cpb_core_set_diagnostics_mode(cpb_core *core, cpb_diagnostics_mode mode);

/**
 * Gives the core random bytes from the platform's random source. The core takes them as additional
 * input to its generators (HMAC_DRBG, NIST SP 800-90A): they only add to its random seed, and a
 * core that holds none makes its first one from CPB_MIN_ENTROPY_LENGTH of them. May be called at
 * any time to add more (format 15). Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param core The core.
 * @param bytes The random bytes.
 * @param length Their number.
 */
cpb_status cpb_core_add_entropy(cpb_core *core, const uint8_t *bytes, size_t length);

/**
 * Gives back one part of a record the core asked to store before. Called after init and before
 * cpb_core_start_session, once for every record the application holds, parts in order. A record of
 * an earlier form is read as it is; one of a later form than the library reads gives
 * CPB_STATUS_RECORD_TOO_NEW (api.md 5.2). Not thread-safe: call it for one object from one thread
 * at a time.
 *
 * @param core The core.
 * @param record_kind The kind of the record.
 * @param record_index Its index.
 * @param record_length The length of the whole record.
 * @param offset The position of this part.
 * @param bytes The bytes of this part.
 * @param length Their number.
 */
cpb_status cpb_core_load_record(
    cpb_core *core,
    cpb_record_kind record_kind,
    uint32_t record_index,
    uint64_t record_length,
    uint64_t offset,
    const uint8_t *bytes,
    size_t length);

/**
 * Makes the key pair of the device for a cipher suite and queues it as a record. For a device whose
 * key is in the core and that has none yet. Not thread-safe: call it for one object from one thread
 * at a time.
 *
 * @param core The core.
 * @param cipher_suite The cipher suite of the key.
 */
cpb_status cpb_core_generate_device_key(cpb_core *core, cpb_cipher_suite cipher_suite);

/**
 * Gives the public key of a device key held outside the core (CPB_KEY_EXTERNAL). Not thread-safe:
 * call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param cipher_suite The cipher suite of the key.
 * @param public_key The public key, Nkd bytes.
 * @param length Its length.
 */
cpb_status cpb_core_set_external_device_key(
    cpb_core *core,
    cpb_cipher_suite cipher_suite,
    const uint8_t *public_key,
    size_t length);

/**
 * Copies the public key of the device, for the group owner at the creation of a group (format
 * 11.1). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param buffer Receives the key.
 * @param capacity The size of buffer; device_public_key of cpb_get_suite_lengths is enough. A
 *     smaller buffer gives CPB_STATUS_BUFFER_TOO_SMALL and the length needed.
 * @param length Receives the length of the key.
 */
cpb_status cpb_core_get_device_key(
    const cpb_core *core,
    uint8_t *buffer,
    size_t capacity,
    size_t *length);

/**
 * Takes the cipher suite and the Group that the group owner gives, outside the bus, to the device
 * that hosts the first group state (assumption 9). The core keeps them as CPB_RECORD_GROUP and
 * waits for the full group state from the tool, also after a restart, when the tool seals it to the
 * new session (format 11.1). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param group The cipher suite and the Group.
 */
cpb_status cpb_core_bind_group(cpb_core *core, const cpb_group_binding *group);

/**
 * Ends the current session, if any, and begins a new one: raises the boot count and, if this
 * startup has not yet done so, makes a new random seed, queues both as one record, and announces
 * the session once the application confirms the record (format 15). Called at every start, and when
 * the application ends a session early. Not thread-safe: call it for one object from one thread at
 * a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 */
cpb_status cpb_core_start_session(cpb_core *core, uint64_t now);

/**
 * Shortens the session lifetime below the maximum of the group state (goal 8). The lower of the two
 * holds. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param seconds The lifetime in seconds.
 */
cpb_status cpb_core_set_session_lifetime(cpb_core *core, uint32_t seconds);

/**
 * Gives the core one part of a bus message that the transport delivered whole (format 12). A
 * message the application holds whole is one part with offset 0. A long one, such as a full group
 * state or a HostLine, may come in parts in order; the core reads it as a stream (format 13.3). Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param from Where the message came from.
 * @param message_length The length of the whole message.
 * @param offset The position of this part.
 * @param bytes The bytes of this part.
 * @param length Their number.
 */
cpb_status cpb_core_receive(
    cpb_core *core,
    uint64_t now,
    const cpb_transport_address *from,
    uint64_t message_length,
    uint64_t offset,
    const uint8_t *bytes,
    size_t length);

/**
 * Tells the core the time, when the deadline it gave has come: a session lifetime ends, a
 * bootstrapping code closes. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 */
cpb_status cpb_core_handle_timeout(cpb_core *core, uint64_t now);

/**
 * Gives the time at which the application calls cpb_core_handle_timeout, or CPB_STATUS_EMPTY if
 * there is none. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param deadline Receives the time in milliseconds.
 */
cpb_status cpb_core_poll_deadline(const cpb_core *core, uint64_t *deadline);

/**
 * Gives the next part of a message to send, or CPB_STATUS_EMPTY. A message that waits for a record
 * to be confirmed is not given before the confirmation. Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param core The core.
 * @param transmit Receives the part.
 */
cpb_status cpb_core_poll_transmit(cpb_core *core, cpb_transmit *transmit);

/**
 * Gives the next part of a record to write, or a record to delete, or CPB_STATUS_EMPTY. Not thread-
 * safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param store Receives the part.
 */
cpb_status cpb_core_poll_store(cpb_core *core, cpb_store *store);

/**
 * Tells the core that a record is in nonvolatile memory, or that writing it failed. Only then does
 * the core send what depends on it (assumptions 4, 5 and 6). Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param core The core.
 * @param store_id The store_id of the record.
 * @param result CPB_STATUS_OK, or CPB_STATUS_STORAGE_FAILED.
 * @param underlying_code The platform's error code if writing failed, for the log record; 0
 *     otherwise.
 */
cpb_status cpb_core_confirm_store(
    cpb_core *core,
    uint32_t store_id,
    cpb_status result,
    int32_t underlying_code);

/**
 * Gives the next event for the application, or CPB_STATUS_EMPTY. Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param core The core.
 * @param event Receives the event.
 */
cpb_status cpb_core_poll_event(cpb_core *core, cpb_event *event);

/**
 * Gives the next log record, or CPB_STATUS_EMPTY. Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param core The core.
 * @param record Receives the record.
 */
cpb_status cpb_core_poll_log(cpb_core *core, cpb_log_record *record);

/**
 * Copies the log record of the last call that failed, for the application to show with
 * cpb_describe_log_record; CPB_STATUS_EMPTY if none failed. Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param core The core.
 * @param record Receives the record.
 */
cpb_status cpb_core_last_error(const cpb_core *core, cpb_log_record *record);

/**
 * Gives the next content to sign with a device key held outside the core, or CPB_STATUS_EMPTY. Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param request Receives the request.
 */
cpb_status cpb_core_poll_signature_request(cpb_core *core, cpb_signature_request *request);

/**
 * Gives the signature for a request; the message that waits for it is then queued. Not thread-safe:
 * call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param request_id The request_id.
 * @param signature The signature, Nsd bytes.
 * @param length Its length.
 */
cpb_status cpb_core_supply_signature(
    cpb_core *core,
    uint32_t request_id,
    const uint8_t *signature,
    size_t length);

/**
 * Tells the core that the signature for a request will not come, for example because the person
 * cancelled the dialog of the platform. The core drops the message that waited for it and queues a
 * log record with CPB_STATUS_SIGNATURE_CANCELLED; a session that waited for its announcement stays
 * unannounced until cpb_core_start_session. Not thread-safe: call it for one object from one thread
 * at a time.
 *
 * @param core The core.
 * @param request_id The request_id.
 */
cpb_status cpb_core_cancel_signature_request(cpb_core *core, uint32_t request_id);

/**
 * Copies the snapshot of what the core holds: role, epoch, numbers, readiness, and its
 * state_version, the number of the last event it includes. Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param core The core.
 * @param state Receives the state.
 */
cpb_status cpb_core_get_state(const cpb_core *core, cpb_core_state *state);

/**
 * Copies what the core holds about one device whose session it holds, by position from 0 to
 * peer_count - 1 of cpb_core_state. Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param core The core.
 * @param position The position.
 * @param peer Receives the device.
 */
cpb_status cpb_core_get_peer(const cpb_core *core, uint32_t position, cpb_peer_state *peer);

/**
 * Copies one transport address from which the core accepted a message of a device, most recent
 * first, and when. A device keeps one session over every address; the application chooses which to
 * send on. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param device The device.
 * @param position From 0 to address_count - 1 of cpb_peer_state.
 * @param address Receives the address.
 * @param last_received Receives the time the core last accepted a message from it there.
 */
cpb_status cpb_core_get_peer_address(
    const cpb_core *core,
    const cpb_key_reference *device,
    uint32_t position,
    cpb_transport_address *address,
    uint64_t *last_received);

/**
 * Begins a transfer to a receiver with a setup packet that states its length and application
 * protocol (goals 3 and 4). Allowed only to a receiver the group state permits, while the device is
 * ready and not suspended. The transfer takes a place among max_open_transfers until it ends, its
 * last packet is sent, or the application cancels it (cpb_core_cancel_transfer); with no place free
 * it returns CPB_STATUS_CAPACITY. Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param receiver The receiver.
 * @param max_transfer_length The most data packets, at least 1.
 * @param application_protocol The application protocol number.
 * @param transfer_number Receives the transfer number.
 */
cpb_status cpb_core_open_transfer(
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *receiver,
    uint32_t max_transfer_length,
    uint16_t application_protocol,
    uint32_t *transfer_number);

/**
 * Sends one data packet of a transfer the core opened. The application chooses the packet number,
 * so it can send a lost packet again; the core refuses a number beyond the declared length and
 * anything after the packet marked last. When its queue is full it returns CPB_STATUS_BLOCKED and
 * later reports CPB_EVENT_TRANSFER_WRITABLE. Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param receiver The receiver.
 * @param transfer_number The transfer.
 * @param packet_number The packet number, from 1 to the declared length.
 * @param end_of_transfer Marks the last packet; its number is above every number sent.
 * @param payload The payload.
 * @param length At most CPB_MAX_PAYLOAD_LENGTH.
 */
cpb_status cpb_core_send_data(
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *receiver,
    uint32_t transfer_number,
    uint32_t packet_number,
    bool end_of_transfer,
    const uint8_t *payload,
    size_t length);

/**
 * Sender: forgets a transfer it opened and has not ended, with its queued data packets, and frees
 * its place among the open transfers. Nothing is sent: the receiver keeps the transfer until it
 * forgets it (goal 4) or the transfer ends (goal 3). Later calls of cpb_core_send_data for it
 * return CPB_STATUS_UNKNOWN_TRANSFER. Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param receiver The receiver.
 * @param transfer_number The transfer.
 */
cpb_status cpb_core_cancel_transfer(
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *receiver,
    uint32_t transfer_number);

/**
 * Sets how many data packets the core accepts in a transfer of one application protocol (goal 4).
 * The limit of a transfer is fixed when its setup packet is accepted. Not thread-safe: call it for
 * one object from one thread at a time.
 *
 * @param core The core.
 * @param application_protocol The application protocol number.
 * @param max_packets The most data packets per transfer.
 */
cpb_status cpb_core_set_receive_limit(
    cpb_core *core,
    uint16_t application_protocol,
    uint32_t max_packets);

/**
 * Raises the threshold of transfer numbers of one sender and drops its transfers at or below it
 * (goal 4). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param sender The sender.
 * @param threshold The highest transfer number forgotten.
 */
cpb_status cpb_core_forget_transfers(
    cpb_core *core,
    const cpb_key_reference *sender,
    uint32_t threshold);

/**
 * Raises the threshold of packet numbers of one received transfer and drops what it remembers at or
 * below it (goal 4). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param sender The sender.
 * @param transfer_number The transfer.
 * @param threshold The highest packet number forgotten.
 */
cpb_status cpb_core_forget_packets(
    cpb_core *core,
    const cpb_key_reference *sender,
    uint32_t transfer_number,
    uint32_t threshold);

/**
 * Host: suspends another group member's outgoing transfers, issues a new group state certificate
 * and sends it (goal 9). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param member The group member, not the host itself.
 */
cpb_status cpb_core_suspend_member(cpb_core *core, uint64_t now, const cpb_key_reference *member);

/**
 * Host: cancels a suspension, issues a new group state certificate and sends it (goal 9). Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param member The group member.
 */
cpb_status cpb_core_cancel_suspension(
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *member);

/**
 * Host: issues a group state certificate again for the group state it holds, with the suspensions
 * and key revocations in force, under the next host number, and sends it to the sessions it holds
 * (format 6.7, 9.6). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 */
cpb_status cpb_core_certify_group_state(cpb_core *core, uint64_t now);

/**
 * Host: makes a bootstrapping code for one new device, optionally naming its key, valid for a
 * limited time, and writes it for the application to carry to the new device outside the bus
 * (format 8.1). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param valid_seconds How long the code stays open.
 * @param new_device The key reference of the new device, or NULL for a code that names none.
 * @param code Receives the BootstrappingCode or BootstrappingCodeNamedDevice message.
 * @param capacity The size of code.
 * @param length Receives the length of the message.
 * @param code_id Receives the number of the code, by which cpb_core_revoke_bootstrapping_code
 *     closes it and CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED names it; may be NULL.
 */
cpb_status cpb_core_issue_bootstrapping_code(
    cpb_core *core,
    uint64_t now,
    uint32_t valid_seconds,
    const cpb_key_reference *new_device,
    uint8_t *code,
    size_t capacity,
    size_t *length,
    uint32_t *code_id);

/**
 * Host: takes a bootstrapping code that a new device issued and that reached the host outside the
 * bus, and keeps it open for a limited time (format 8.1). Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param valid_seconds How long the code stays open.
 * @param code The BootstrappingCodeFromDevice message.
 * @param length Its length.
 * @param code_id Receives the number of the code, by which cpb_core_revoke_bootstrapping_code
 *     closes it and CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED names it; may be NULL.
 */
cpb_status cpb_core_accept_bootstrapping_code(
    cpb_core *core,
    uint64_t now,
    uint32_t valid_seconds,
    const uint8_t *code,
    size_t length,
    uint32_t *code_id);

/**
 * New device: makes a bootstrapping code that names this device, for the application to carry to
 * the host outside the bus (format 8.1). Not thread-safe: call it for one object from one thread at
 * a time.
 *
 * @param core The core.
 * @param code Receives the BootstrappingCodeFromDevice message.
 * @param capacity The size of code.
 * @param length Receives the length of the message.
 */
cpb_status cpb_core_issue_device_bootstrapping_code(
    cpb_core *core,
    uint8_t *code,
    size_t capacity,
    size_t *length);

/**
 * New device: begins bootstrapping with a bootstrapping code, either one the host issued or the one
 * this device issued, and sends the new device announcement (format 8.2). The proposed display name
 * goes to the host in the bootstrap acknowledgement. Not thread-safe: call it for one object from
 * one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param code The bootstrapping code message.
 * @param code_length Its length.
 * @param proposed_display_name UTF-8, 1 to CPB_MAX_DISPLAY_NAME_LENGTH bytes.
 * @param name_length Its length.
 */
cpb_status cpb_core_start_bootstrapping(
    cpb_core *core,
    uint64_t now,
    const uint8_t *code,
    size_t code_length,
    const uint8_t *proposed_display_name,
    size_t name_length);

/**
 * New device: makes a short bootstrapping code at random, keeps only its registration as a record,
 * and writes the digits for the application to show once; the core does not keep them (format 8.6).
 * A device whose code is printed instead gets its registration record at manufacture.
 * CPB_STATUS_NOT_IN_SUITE in a suite without short codes. Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param core The core.
 * @param pbkdf_iterations Iterations of PBKDF2, from CPB_MIN_PBKDF_ITERATIONS to
 *     CPB_MAX_PBKDF_ITERATIONS; ignored with SESPAKE, whose count is fixed (format 8.6).
 * @param digits Receives the digits in ASCII, without NUL.
 * @param capacity The size of digits; CPB_MAX_SHORT_CODE_DIGITS is enough.
 * @param length Receives the number of digits.
 */
cpb_status cpb_core_issue_short_code(
    cpb_core *core,
    uint32_t pbkdf_iterations,
    char *digits,
    size_t capacity,
    size_t *length);

/**
 * New device: a person opens a window for the short bootstrapping code, for at most
 * CPB_MAX_SHORT_CODE_WINDOW_SECONDS; the core announces itself with ShortCodeAnnouncement and takes
 * one attempt at a time. Before each attempt it raises its count of failed attempts in a record and
 * waits for the confirmation. The window closes by its deadline (cpb_core_poll_deadline), by the
 * limits of failed attempts, on success, by cpb_core_close_short_code_window, or at a restart,
 * after which the core starts with no window open; opening it sets back the count the format lets a
 * person set back (format 8.6). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param window_seconds How long the window stays open, at most CPB_MAX_SHORT_CODE_WINDOW_SECONDS.
 * @param proposed_display_name UTF-8, 1 to CPB_MAX_DISPLAY_NAME_LENGTH bytes.
 * @param name_length Its length.
 */
cpb_status cpb_core_open_short_code_window(
    cpb_core *core,
    uint64_t now,
    uint32_t window_seconds,
    const uint8_t *proposed_display_name,
    size_t name_length);

/**
 * New device: closes the open window for the short bootstrapping code at once, as at its deadline;
 * an attempt in progress ends as failed. The counts of failed attempts stay as they are. The core
 * reports CPB_EVENT_SHORT_CODE_WINDOW_CLOSED with CPB_SHORT_CODE_CLOSED_EARLY (format 8.6). Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 */
cpb_status cpb_core_close_short_code_window(cpb_core *core, uint64_t now);

/**
 * Host: takes the digits of a short bootstrapping code that a person typed, for one bootstrapping
 * and a limited time, and answers the next ShortCodeAnnouncement with them. It closes the code
 * after CPB_MAX_SHORT_CODE_FAILURES failed checks, and in suite 0x0005 also after
 * CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW in a row, until a person types it again (format 8.6). Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param valid_seconds How long the code stays open.
 * @param digits The digits in ASCII.
 * @param length Their number.
 * @param code_id Receives the number of the code, by which cpb_core_revoke_bootstrapping_code
 *     closes it and CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED names it; may be NULL.
 */
cpb_status cpb_core_enter_short_code(
    cpb_core *core,
    uint64_t now,
    uint32_t valid_seconds,
    const char *digits,
    size_t length,
    uint32_t *code_id);

/**
 * Host: closes an open bootstrapping code at once, as when its time passes; a bootstrapping begun
 * with it and not yet ended ends as failed. The core reports CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED
 * with CPB_CODE_REVOKED (format 8.1, 8.6). Not thread-safe: call it for one object from one thread
 * at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param code_id The number the issue, accept or enter function gave the code.
 */
cpb_status cpb_core_revoke_bootstrapping_code(cpb_core *core, uint64_t now, uint32_t code_id);

/* ----------------------------------- The group owner's tool ----------------------------------- */

/**
 * The tool with which the group owner approves group states, updates the owner key, closes the
 * group and takes admission requests from the host.
 */

/**
 * Computes the memory a tool with this configuration needs. Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param config The configuration.
 * @param size Receives the size in bytes.
 */
cpb_status cpb_tool_memory_size(const cpb_tool_config *config, size_t *size);

/**
 * Makes a tool in the given memory. Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param tool Receives the tool.
 * @param memory The memory.
 * @param memory_size Its size in bytes.
 * @param config The same configuration as given to cpb_tool_memory_size.
 */
cpb_status cpb_tool_init(
    cpb_tool **tool,
    void *memory,
    size_t memory_size,
    const cpb_tool_config *config);

/**
 * As cpb_core_wipe, for the tool: overwrites the owner keys held in the library, its drafts and the
 * state of its random generator, and leaves a mark by which every later call returns
 * CPB_STATUS_WRONG_STATE. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param tool The tool.
 */
cpb_status cpb_tool_wipe(cpb_tool *tool);

/**
 * As cpb_core_set_diagnostics_mode, for the tool. Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param tool The tool.
 * @param mode The mode.
 */
cpb_status cpb_tool_set_diagnostics_mode(cpb_tool *tool, cpb_diagnostics_mode mode);

/**
 * As cpb_core_add_entropy, for the tool. Not thread-safe: call it for one object from one thread at
 * a time.
 *
 * @param tool The tool.
 * @param bytes The random bytes.
 * @param length Their number.
 */
cpb_status cpb_tool_add_entropy(cpb_tool *tool, const uint8_t *bytes, size_t length);

/**
 * As cpb_core_load_record, for the tool. Owner key updates (CPB_RECORD_TOOL_OWNER_KEY_UPDATE) are
 * not loaded at start; the application gives them only when the tool asks
 * (CPB_TOOL_EVENT_OWNER_KEY_UPDATES_WANTED). Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param tool The tool.
 * @param record_kind The kind of the record.
 * @param record_index Its index.
 * @param record_length The length of the whole record.
 * @param offset The position of this part.
 * @param bytes The bytes of this part.
 * @param length Their number.
 */
cpb_status cpb_tool_load_record(
    cpb_tool *tool,
    cpb_record_kind record_kind,
    uint32_t record_index,
    uint64_t record_length,
    uint64_t offset,
    const uint8_t *bytes,
    size_t length);

/**
 * For owner keys held outside the library (CPB_KEY_EXTERNAL), before cpb_tool_create_group: gives
 * the public owner key of epoch 0 and the public next owner key, which the application keeps apart
 * from it (format 6.5). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param tool The tool.
 * @param owner_key The public owner key of epoch 0, Nko bytes.
 * @param owner_key_length Its length.
 * @param next_owner_key The public next owner key, Nko bytes.
 * @param next_owner_key_length Its length.
 */
cpb_status cpb_tool_set_external_owner_keys(
    cpb_tool *tool,
    const uint8_t *owner_key,
    size_t owner_key_length,
    const uint8_t *next_owner_key,
    size_t next_owner_key_length);

/**
 * For owner keys held outside the library, before cpb_tool_update_owner_key: gives the public key
 * of the new next owner key, the one after the key the update reveals (format 6.5). Not thread-
 * safe: call it for one object from one thread at a time.
 *
 * @param tool The tool.
 * @param public_key The public key, Nko bytes.
 * @param length Its length.
 */
cpb_status cpb_tool_set_external_next_owner_key(
    cpb_tool *tool,
    const uint8_t *public_key,
    size_t length);

/**
 * As cpb_core_poll_signature_request, for an owner key held outside the library. Not thread-safe:
 * call it for one object from one thread at a time.
 *
 * @param tool The tool.
 * @param request Receives the request.
 */
cpb_status cpb_tool_poll_signature_request(cpb_tool *tool, cpb_signature_request *request);

/**
 * As cpb_core_supply_signature, for the tool. Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param tool The tool.
 * @param request_id The request_id.
 * @param signature The signature, Nso bytes.
 * @param length Its length.
 */
cpb_status cpb_tool_supply_signature(
    cpb_tool *tool,
    uint32_t request_id,
    const uint8_t *signature,
    size_t length);

/**
 * As cpb_core_cancel_signature_request, for the tool: the approval or update that waited for the
 * signature is not made. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param tool The tool.
 * @param request_id The request_id.
 */
cpb_status cpb_tool_cancel_signature_request(cpb_tool *tool, uint32_t request_id);

/**
 * Gives the next request to delete an owner key held outside the library from its key store, after
 * the owner key update that ended its epoch is confirmed (format 11). Copies kept outside the bus
 * are not the library's to ask for. Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param tool The tool.
 * @param request Receives the request.
 */
cpb_status cpb_tool_poll_key_erasure(cpb_tool *tool, cpb_key_erasure_request *request);

/**
 * Answers a key erasure request. With CPB_STATUS_KEY_NOT_ERASED the tool queues
 * CPB_TOOL_EVENT_OWNER_KEY_NOT_ERASED and a log record, so that the group owner learns which key is
 * still there; it asks no more for that key. Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param tool The tool.
 * @param request_id The request_id.
 * @param result CPB_STATUS_OK once the store has deleted the key, or CPB_STATUS_KEY_NOT_ERASED.
 * @param underlying_code The key store's error code if it could not delete the key; 0 otherwise.
 */
cpb_status cpb_tool_confirm_key_erasure(
    cpb_tool *tool,
    uint32_t request_id,
    cpb_status result,
    int32_t underlying_code);

/**
 * Creates the group: makes the owner key of epoch 0 and the next owner key, or takes the external
 * ones, signs with the next owner key the group closure of epoch 0 in advance and keeps it as a
 * record, and takes the public key of the device that will host the first group state, which
 * reached the group owner outside the bus (assumption 9). The first group state is then a draft
 * that names that device as host. Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param tool The tool.
 * @param host_device_key The public key of the first host, Nkd bytes.
 * @param length Its length.
 * @param host_display_name The display name of the first host, UTF-8.
 * @param name_length Its length.
 */
cpb_status cpb_tool_create_group(
    cpb_tool *tool,
    const uint8_t *host_device_key,
    size_t length,
    const uint8_t *host_display_name,
    size_t name_length);

/**
 * Copies the cipher suite and the Group, for the application to carry to the first host outside the
 * bus (cpb_core_bind_group). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param tool The tool.
 * @param group Receives the cipher suite and the Group.
 */
cpb_status cpb_tool_get_group(const cpb_tool *tool, cpb_group_binding *group);

/**
 * Begins a draft of a group state from the current one: the same lines, host, permissions, display
 * names and session lifetime. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param tool The tool.
 * @param kind The next group state, or an alternate one.
 */
cpb_status cpb_tool_draft_begin(cpb_tool *tool, cpb_draft_kind kind);

/**
 * Adds a line for a device, with its display name, after the last line. Devices added one after
 * another stand in adjacent lines, so a role is a range of lines. Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param tool The tool.
 * @param device_key The public key of the device, Nkd bytes.
 * @param key_length Its length.
 * @param display_name UTF-8, 1 to CPB_MAX_DISPLAY_NAME_LENGTH bytes.
 * @param name_length Its length.
 * @param line_index Receives the line index.
 */
cpb_status cpb_tool_draft_add_member(
    cpb_tool *tool,
    const uint8_t *device_key,
    size_t key_length,
    const uint8_t *display_name,
    size_t name_length,
    uint16_t *line_index);

/**
 * Removes the line of a device, with every permission to it and from it. The lines after it move up
 * by one. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param tool The tool.
 * @param device The device.
 */
cpb_status cpb_tool_draft_remove_member(cpb_tool *tool, const cpb_key_reference *device);

/**
 * Gives the line index of a device in the draft. Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param tool The tool.
 * @param device The device.
 * @param line_index Receives the line index.
 */
cpb_status cpb_tool_draft_find_member(
    const cpb_tool *tool,
    const cpb_key_reference *device,
    uint16_t *line_index);

/**
 * Allows or forbids one sender to send transfers to a range of receivers, given by the first line
 * and the number of lines (goal 7). The format writes each set in its shortest form. Not thread-
 * safe: call it for one object from one thread at a time.
 *
 * @param tool The tool.
 * @param sender_line The line of the sender.
 * @param first_receiver_line The first line of the range.
 * @param receiver_count The number of lines in the range.
 * @param allowed Allow, or forbid.
 */
cpb_status cpb_tool_draft_set_permissions(
    cpb_tool *tool,
    uint16_t sender_line,
    uint16_t first_receiver_line,
    uint16_t receiver_count,
    bool allowed);

/**
 * Names the host of the draft (goal 10: any group member can be made the host). If the application
 * gives the device's limit and the draft has more group members, the draft is still changed and the
 * function returns CPB_STATUS_HOST_MAY_LACK_MEMORY, so that a person decides. Not thread-safe: call
 * it for one object from one thread at a time.
 *
 * @param tool The tool.
 * @param host_line The line of the host.
 * @param host_max_members The max_hosted_members of that device, if the application knows it; 0 if
 *     it does not.
 */
cpb_status cpb_tool_draft_set_host(cpb_tool *tool, uint16_t host_line, uint32_t host_max_members);

/**
 * Sets the maximum session lifetime of the group (goal 8). Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param tool The tool.
 * @param seconds The lifetime in seconds, at least 1.
 */
cpb_status cpb_tool_draft_set_session_lifetime(cpb_tool *tool, uint32_t seconds);

/**
 * Sets the display name of the group (goal 2). Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param tool The tool.
 * @param display_name UTF-8, 1 to CPB_MAX_DISPLAY_NAME_LENGTH bytes.
 * @param name_length Its length.
 */
cpb_status cpb_tool_draft_set_group_name(
    cpb_tool *tool,
    const uint8_t *display_name,
    size_t name_length);

/**
 * Approves the draft and signs it: a next group state under the number two above the current one,
 * and an alternate group state, which must name another host, under the number next above it
 * (format 6.1). The tool queues it as a record. Once the record is confirmed it seals a next group
 * state to the session of its host and deletes the alternate group state it kept, which no device
 * would take any more; an alternate group state it only keeps, and sends when the group owner
 * releases it (cpb_tool_release_alternate_group_state). An alternate group state while one is kept
 * under the same number, or one that names the current host, gives CPB_STATUS_WRONG_STATE. When a
 * group state the tool sends names a host other than the host of the group state before it, the
 * tool also seals it, with the owner key updates from the former host's epoch on, to the session of
 * the former host; it asks the application for those updates
 * (CPB_TOOL_EVENT_OWNER_KEY_UPDATES_WANTED) (format 11). Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param tool The tool.
 */
cpb_status cpb_tool_approve_draft(cpb_tool *tool);

/**
 * Moves the group to the next owner key by pre-rotation: makes a new next owner key, or takes the
 * external one, has the next owner key sign the owner key update that reveals it and names the hash
 * of the new next owner key, signs with the new next owner key the group closure of the new epoch
 * in advance, and sends the update to the host. The old owner key takes no part. Once the update is
 * confirmed, the tool erases the owner key of the epoch that has ended: in the library at once, by
 * rewriting CPB_RECORD_OWNER_KEY with the key the update revealed; held outside, by a key erasure
 * request (cpb_tool_poll_key_erasure). The update changes neither the host, nor the group members,
 * nor the permissions (goal 10, format 6.5, 6.6). Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param tool The tool.
 */
cpb_status cpb_tool_update_owner_key(cpb_tool *tool);

/**
 * Closes the group: queues the group closure of the current epoch, approved in advance with the
 * next owner key, for the host and for all devices; anyone may deliver it (goal 10, format 6.6).
 * The tool also asks for the owner key updates from epoch 0
 * (CPB_TOOL_EVENT_OWNER_KEY_UPDATES_WANTED) and queues them for all devices with it, so that group
 * members of earlier epochs can pass the epochs they missed. Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param tool The tool.
 */
cpb_status cpb_tool_close_group(cpb_tool *tool);

/**
 * Releases the alternate group state the tool keeps, when the host is lost (goal 10, format 6.1).
 * It needs no signature: the group owner signed it when approving it. The tool makes it its current
 * group state, by writing it as CPB_RECORD_TOOL_GROUP_STATE with index 0 and then deleting the
 * record with index 1, and once the record is confirmed seals it to the session of the device it
 * names as host and, with the owner key updates from the former host's epoch on, to the session of
 * the former host, as for any group state that names another host (format 11). The next group state
 * then takes the number two above it. Without an alternate group state kept, or after
 * cpb_tool_close_group, it returns CPB_STATUS_WRONG_STATE. Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param tool The tool.
 */
cpb_status cpb_tool_release_alternate_group_state(cpb_tool *tool);

/**
 * Gives back one owner key update the tool asked for, as the record it asked to store, in the order
 * of the epochs. The tool checks it against its own hash of the list and queues it for the former
 * host or with the group closure (format 11). Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param tool The tool.
 * @param bytes The record.
 * @param length Its length.
 */
cpb_status cpb_tool_give_owner_key_update(cpb_tool *tool, const uint8_t *bytes, size_t length);

/**
 * Asks the host for the admission requests it holds, with an owner request authorization bound to
 * the request (format 11.3). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param tool The tool.
 */
cpb_status cpb_tool_request_admission_requests(cpb_tool *tool);

/**
 * Gives the tool a message: a session announcement of the host, to which it seals its requests
 * (format 11.1), or a host response (format 11.4). Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param tool The tool.
 * @param from Where the message came from.
 * @param bytes The message.
 * @param length Its length.
 */
cpb_status cpb_tool_receive(
    cpb_tool *tool,
    const cpb_transport_address *from,
    const uint8_t *bytes,
    size_t length);

/**
 * As cpb_core_poll_transmit, for the tool. Not thread-safe: call it for one object from one thread
 * at a time.
 *
 * @param tool The tool.
 * @param transmit Receives the part.
 */
cpb_status cpb_tool_poll_transmit(cpb_tool *tool, cpb_transmit *transmit);

/**
 * As cpb_core_poll_store, for the tool. Not thread-safe: call it for one object from one thread at
 * a time.
 *
 * @param tool The tool.
 * @param store Receives the part.
 */
cpb_status cpb_tool_poll_store(cpb_tool *tool, cpb_store *store);

/**
 * As cpb_core_confirm_store, for the tool. The tool sends nothing it approved before the record of
 * its number is confirmed (assumption 1: the group owner does not forget the last group state
 * number). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param tool The tool.
 * @param store_id The store_id of the record.
 * @param result CPB_STATUS_OK, or CPB_STATUS_STORAGE_FAILED.
 * @param underlying_code The platform's error code if writing failed; 0 otherwise.
 */
cpb_status cpb_tool_confirm_store(
    cpb_tool *tool,
    uint32_t store_id,
    cpb_status result,
    int32_t underlying_code);

/**
 * Gives the next event of the tool, or CPB_STATUS_EMPTY. Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param tool The tool.
 * @param event Receives the event.
 */
cpb_status cpb_tool_poll_event(cpb_tool *tool, cpb_tool_event *event);

/**
 * As cpb_core_poll_log, for the tool. Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param tool The tool.
 * @param record Receives the record.
 */
cpb_status cpb_tool_poll_log(cpb_tool *tool, cpb_log_record *record);

/**
 * As cpb_core_last_error, for the tool. Not thread-safe: call it for one object from one thread at
 * a time.
 *
 * @param tool The tool.
 * @param record Receives the record.
 */
cpb_status cpb_tool_last_error(const cpb_tool *tool, cpb_log_record *record);

#ifdef __cplusplus
}
#endif

#endif /* CPB_H */
