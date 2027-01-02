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
 * Minor version of this interface. From major version 1 on, a later minor version only adds
 * functions, enumeration values and structure fields at the end.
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
 * The group state number of the first group state of each epoch (format 2.4).
 */
#define CPB_FIRST_GROUP_STATE_NUMBER 1u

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
 * The longest note the application of a host keeps with an open bootstrapping code, in bytes
 * (cpb_core_set_code_note). The core does not read it; it hands it back with the admission request
 * made with the code.
 */
#define CPB_MAX_CODE_NOTE_LENGTH 80u

/**
 * Bytes from a random source the core needs to make its first random seed, when it holds none, and
 * cpb_make_owner_key_pair to make a key pair: 3s/2 for the security strength s of 256 bits of
 * HMAC_DRBG with SHA-256 (NIST SP 800-90C, 2.6 item 11 and 4.3.1 item 7; NIST SP 800-90A Rev. 1,
 * 8.6.7).
 */
#define CPB_MIN_ENTROPY_LENGTH 48u

/**
 * Alignment in bytes of the memory the application gives to a core.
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
 * CPB_STATUS_EMPTY also queues a log record that tells the cause; a call that cannot change a core
 * gives its error only as its status, and CPB_STATUS_BLOCKED queues none (api.md 9.2). The class of
 * every status (cpb_status_class) is fixed in this description.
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
     * The core discarded the message it was given (format 3.5) and sends nothing in answer, except
     * as api.md 4.1 says. Not an error of the caller: the log record names the check that failed.
     */
    CPB_STATUS_DISCARDED = 2,
    /**
     * An argument is out of its range, a pointer that must not be NULL is NULL, a struct_size is
     * smaller than the structure of the first minor version (api.md 2.3), or an output of the call
     * overlaps another pointer of it or a buffer of the call lies in the memory of its object
     * (api.md 2.2).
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
     * started, or a draft while something the group owner approved is not yet taken, or any call
     * after cpb_core_wipe.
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
     * The device holds no group state certificate in this session yet, or, on the host, no group
     * state of the epoch of the receiver yet, and sends no transfer (goal 9, format 9.5).
     */
    CPB_STATUS_NOT_READY = 12,
    /**
     * The core holds no session of the named device.
     */
    CPB_STATUS_NO_PEER_SESSION = 13,
    /**
     * The packet number is beyond the declared transfer length, or the application already gave the
     * last packet of the transfer (goal 4).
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
     * A table of the core is full: the limits given to memory_size are reached. Also when a
     * bootstrapping code or a message in a group copy has a tail longer than the format allows
     * (format 3.3).
     */
    CPB_STATUS_CAPACITY = 17,
    /**
     * The device has stopped in this group: its own key is copied, the group owner removed it, it
     * took the group closure as a group member or as a device that has been bootstrapped, or its
     * boot count can grow no more (format 13.2). It returns only by bootstrapping with a new device
     * key (goals 2, 8 and 10).
     */
    CPB_STATUS_STOPPED = 18,
    /**
     * The call is for the host, and this device is not the host.
     */
    CPB_STATUS_NOT_HOST = 19,
    /**
     * The application reported that it could not write a record; the core sends nothing that
     * depends on it.
     */
    CPB_STATUS_STORAGE_FAILED = 20,
    /**
     * A record given to load_record is malformed or does not agree with the records loaded before
     * it, or the records given back do not fit together when the core takes them at the start
     * (api.md 3.1).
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
     * Host after the group closure: the core only brings group members that fell behind to the
     * epoch of the group closure; it sends no transfer, bootstraps no device and issues no group
     * state certificate (goal 10, format 6.6).
     */
    CPB_STATUS_GROUP_CLOSED = 33,
    /**
     * The core has queued the new random seed of this startup as a record and makes no key or
     * random value until the application confirms it (format 15); call again after the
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
     * The core can host a group, and the group owner can manage the group on it: the functions and
     * records of the host.
     */
    CPB_BUILD_FEATURE_HOST = 1,
    /**
     * The core can hold the private key of the device itself (CPB_KEY_IN_LIBRARY), and the library
     * has cpb_make_owner_key_pair, cpb_make_owner_key_pair_from_seed and cpb_sign_with_owner_key;
     * without it the device key is external.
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
     * No rule that has a value here; see the status. Also for a message the core discards only
     * because its state does not take it (format C.3), where no other value names that.
     */
    CPB_CHECK_NONE = 0,
    /**
     * The major version differs from the core's own (format 3.2, 3.6).
     */
    CPB_CHECK_MAJOR_VERSION = 1,
    /**
     * A message kind or packet kind the core does not know, or one that the cipher suite of the
     * group does not define (format 3.5, 4.2).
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
     * A malformed list, a value outside its field, bytes beyond the last field, a display name that
     * does not have the hash in its line, or a packet without content or, in suite 0x0005, longer
     * than the longest packet of the suite (format 2.2, 3.3, 3.5, 9.1, 9.10, 9.15).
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
     * No key of the core opens the packet, or a packet longer than those that a device other than
     * the host sends has the key pointer of no key of the host (format 9.3).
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
     * the one held or than the last one taken (goal 7, format 7.5).
     */
    CPB_CHECK_SESSION = 15,
    /**
     * The packet was made under another group state, a group state is older than the one held, or a
     * group state certificate is for another group state or does not come after the one held (goals
     * 2, 9; format 6.7, 9.6).
     */
    CPB_CHECK_GROUP_STATE_NUMBER = 16,
    /**
     * A group state differs from one accepted under the same number (goal 2, format 7.4, 9.7). If
     * its owner signature verifies with the owner key the core holds for that epoch, the core also
     * gives CPB_EVENT_CONFLICTING_GROUP_STATE.
     */
    CPB_CHECK_CONFLICTING_GROUP_STATE = 17,
    /**
     * A message of another epoch than the one the core can take, or of another Group under the same
     * epoch (goal 10, format 6.5).
     */
    CPB_CHECK_EPOCH = 18,
    /**
     * A transfer or packet number at or below a threshold of the receiver (goal 4).
     */
    CPB_CHECK_THRESHOLD = 19,
    /**
     * A packet beyond the transfer length, the receiver's limit or the packet marked last (goal 4).
     */
    CPB_CHECK_TRANSFER_LENGTH = 20,
    /**
     * A packet taken before (goal 7, format 9.12), or a bootstrapping whose admission request would
     * have the code number of one the host holds already (format 8.5).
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
     * The core takes no step in its group (goals 2, 8 and 10; format 6.6, 7.3, 7.6).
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
     * The recovery key that an owner key update or a group closure reveals, or that the application
     * gives, does not have the recovery key hash of the Group, or a Group names its own confirming
     * key as its recovery key (format 6.5, 6.6, 6.9, 11.1).
     */
    CPB_CHECK_RECOVERY_KEY = 34,
    /**
     * A group state names another host than the group state of the same epoch that the device holds
     * (format 6.1, 7.4, 9.7).
     */
    CPB_CHECK_OTHER_HOST_IN_EPOCH = 35,
    /**
     * The owner key of a group state, or the one that the application gives with an approval, is
     * not the owner key that the device holds for the epoch; or, in the first approval of an epoch,
     * it is a key that the group owner already uses for something else (format 6.1, 7.4, 9.7,
     * 11.3).
     */
    CPB_CHECK_OWNER_KEY = 36,
    /**
     * A table of the core is full (outside the bus: goals, Outside the Bus), the message is longer
     * than the memory the core has for it, or an owner key update came while the core still records
     * an earlier change of its group (format 3.3, 6.5). For a session announcement: no room for the
     * session or the boot count of one more device, after which the core may begin a new session
     * (format 7.5).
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
     * Packet (format 9.1).
     */
    CPB_MESSAGE_PACKET = 18,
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
    /**
     * GroupCopy (format 11.5).
     */
    CPB_MESSAGE_GROUP_COPY = 32,
    /**
     * RecoveryKeyProof (format 6.9).
     */
    CPB_MESSAGE_RECOVERY_KEY_PROOF = 33,
    /**
     * OwnerKeyConfirmation (format 6.10).
     */
    CPB_MESSAGE_OWNER_KEY_CONFIRMATION = 34,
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
    /**
     * Display name packet (format 9.15).
     */
    CPB_PACKET_DISPLAY_NAME = 11,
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
    /**
     * The application itself: a group closure signed on this device (cpb_core_sign_group_closure).
     * It closes the group once the application delivers it, so the application sends it to no
     * device before the group owner closes the group.
     */
    CPB_DESTINATION_APPLICATION = 3,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_DESTINATION_KIND_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_destination_kind;

/**
 * What the core is in its group (goal 6: one set of rules for every device).
 */
typedef enum cpb_role {
    /**
     * No group yet.
     */
    CPB_ROLE_OUTSIDE = 0,
    /**
     * The device on which the group owner creates the group, or that is to become the host with a
     * group copy, before the first group state it hosts: it holds no session and takes nothing from
     * the network (format 11.2, 11.6).
     */
    CPB_ROLE_HOST_WITHOUT_GROUP_STATE = 6,
    /**
     * Bootstrapped: knows the group, but no group state names it yet (goal 2).
     */
    CPB_ROLE_NEW_DEVICE = 1,
    /**
     * A group member.
     */
    CPB_ROLE_MEMBER = 2,
    /**
     * The host of the group: the group owner approved on it the group state it holds. An owner key
     * update that was not made on it, or a HostLine whose group state names another host, ends the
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
 * Which group state cpb_core_get_group_state and cpb_core_get_group_state_line read.
 */
typedef enum cpb_group_state_source {
    /**
     * The group state that the host holds, until it takes the next one: also while an approved one
     * is not yet taken, after an owner key update made on the host, with the epoch of the group
     * state, and after the group closure. cpb_core_get_state gives the epoch the core holds.
     */
    CPB_GROUP_STATE_SOURCE_HOSTED = 1,
    /**
     * The group state of the group copy that this device took to become the host, until it is the
     * host (cpb_core_take_group_copy). Its epoch may be earlier than the latest one of the copy,
     * which cpb_core_get_state gives.
     */
    CPB_GROUP_STATE_SOURCE_COPY = 2,
    /**
     * The draft (cpb_core_draft_begin), until cpb_core_approve_draft, and again if that approval is
     * cancelled.
     */
    CPB_GROUP_STATE_SOURCE_DRAFT = 3,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_GROUP_STATE_SOURCE_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_group_state_source;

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
     * The core took the group closure as a group member or as a device that has been bootstrapped
     * (goal 10). The host does not stop: it reports CPB_EVENT_GROUP_CLOSED (format 6.6).
     */
    CPB_STOP_GROUP_CLOSED = 3,
    /**
     * A later group state the group owner approved does not name the device's key, with the proof
     * that the key is absent: in a HostLine (format 7.4, 7.6) or in a group state update packet
     * (format 9.7). It returns to the group only by bootstrapping with a new device key (goal 2).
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
 * Where the private device key of a core is (format 15, Non-extractable device keys). The core
 * never holds a private key of the group owner.
 */
typedef enum cpb_key_location {
    /**
     * The core holds the private key and signs itself; the key is a secret record.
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
     * The recovery key of the Group in the content to sign, kept apart. It signs at most three
     * things: the proof that it is the recovery key, once, when it is made; the group closure of
     * its epoch; and the owner key update that reveals it (format 6.5, 6.6, 6.9). From that update
     * on it is the confirming key of the new epoch.
     */
    CPB_SIGNING_KEY_RECOVERY = 2,
    /**
     * The confirming key of the current epoch: the recovery key that began the epoch, or in epoch 0
     * the key made for this alone. It signs one thing, once: the owner key confirmation (format
     * 6.10, 11.3).
     */
    CPB_SIGNING_KEY_CONFIRMING = 3,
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
     * The code was closed before its time: the application closed it
     * (cpb_core_revoke_bootstrapping_code), or the host took the group closure, after which it
     * bootstraps no device (format 6.6).
     */
    CPB_CODE_REVOKED = 3,
    /**
     * The owner key was updated on this host, which had issued the code: the code names the Group
     * of the epoch that has ended, so no new device is bootstrapped with it (format 8.1).
     */
    CPB_CODE_OWNER_KEY_UPDATED = 4,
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
     * CPB_MAX_SHORT_CODE_FAILURES failed attempts. With SPAKE2+ (suites 0x0001 to 0x0004) a person
     * may open a new window with the same code, which sets the count back to zero. With SESPAKE
     * (suite 0x0005) the code is spent: a device that shows its code issues a new one, and a device
     * whose code is printed is bootstrapped with a long bootstrapping code.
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
 * A record the core keeps in nonvolatile memory. The application stores the bytes as they are, on
 * this device only and never in a backup, and gives them back with cpb_core_load_record at the next
 * start; CPB_RECORD_GROUP_COPY alone is made to leave the device and is not given back. The bytes
 * begin with the kind and the version of the form of the record, except those of
 * CPB_RECORD_GROUP_COPY, which are the GroupCopy message itself (format 11.5).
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
     * The cipher suite and the Group (confirming key, epoch and recovery key hash) the device holds
     * (format 13.3).
     */
    CPB_RECORD_GROUP = 3,
    /**
     * The signed group state last accepted, with the owner key of its epoch (assumptions 5 and 6,
     * format 6.1). The index is 0 or 1: a new group state is stored beside the one it replaces, and
     * the application gives back what it holds under both.
     */
    CPB_RECORD_GROUP_STATE = 4,
    /**
     * The device's own line of that group state, with its display name and salt; the index is that
     * of the group state.
     */
    CPB_RECORD_OWN_LINE = 5,
    /**
     * The line of the host of that group state; the index is that of the group state.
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
     * host (goal 8). The index is the slot. For evidence that came from the host, the core reports
     * CPB_EVENT_COPIED_KEY_EVIDENCE once this record is confirmed; after a failed write it keeps
     * nothing until the evidence comes again.
     */
    CPB_RECORD_COPIED_KEY_REFERENCE = 10,
    /**
     * That the group owner removed the device (assumption 5: that it has stopped; format 7.4, 9.7).
     */
    CPB_RECORD_REMOVED = 26,
    /**
     * New device: the registration of its short bootstrapping code, the salt and iterations and w0
     * and L, or Q_PW with SESPAKE; not the code. Deleted once the device is bootstrapped with any
     * code, creates a group or takes a group copy, and, with SESPAKE, once the code is spent
     * (format 8.6).
     */
    CPB_RECORD_SHORT_CODE_REGISTRATION = 27,
    /**
     * New device: its counts of failed attempts with the short bootstrapping code, written before
     * each attempt. Deleted once the device is bootstrapped with any code, creates a group or takes
     * a group copy; those of a spent code stay until the device issues a new one (format 8.6).
     */
    CPB_RECORD_SHORT_CODE_FAILURES = 28,
    /**
     * The group closure the device took. A group member has stopped; the host brings group members
     * that fell behind to its epoch and gives it to them (assumption 5, goal 10, format 6.6).
     */
    CPB_RECORD_GROUP_CLOSURE = 12,
    /**
     * Host: the full group state it hosts. On a device that took a group copy, the one of the copy,
     * from which it begins its draft; it does not make the device the host (format 6.4, 11.5).
     */
    CPB_RECORD_FULL_GROUP_STATE = 13,
    /**
     * Host: the last group state certificate it issued, with its suspensions and key revocations,
     * written before it is sent (assumption 5).
     */
    CPB_RECORD_GROUP_STATE_CERTIFICATE = 15,
    /**
     * Host, and a device that took a group copy: one owner key update it keeps, made on it or taken
     * in a group copy; the index is the epoch it leaves (format 13.3).
     */
    CPB_RECORD_OWNER_KEY_UPDATE = 16,
    /**
     * Host: the epoch of the oldest owner key update it keeps (assumption 5, format 13.3). Until it
     * is confirmed and the updates no longer kept are deleted, the next change of the group on this
     * device and a group copy wait.
     */
    CPB_RECORD_OLDEST_KEPT_EPOCH = 17,
    /**
     * Host: the Group of an epoch in which it is or has been the host; the index is the epoch
     * (format 13.3). The core is the host after a restart only with this record of the epoch it is
     * in: a device that stops being the host deletes these records, and a group copy writes none.
     * Until it is confirmed, the next change of the group on this device waits.
     */
    CPB_RECORD_HOSTED_GROUP = 18,
    /**
     * Host: an admission request it holds until the group owner decides on it; the index is the
     * slot (format 8.5). Until it is confirmed, the core does not show the request, reports no
     * event of it and does not announce its session to the new device; after a failed write it asks
     * again as for any record (api.md 5.2).
     */
    CPB_RECORD_ADMISSION_REQUEST = 19,
    /**
     * Host, and a device that took a group copy: the recovery key proof of the Group it holds,
     * which it puts into each group copy (format 6.9, 11.5).
     */
    CPB_RECORD_RECOVERY_KEY_PROOF = 31,
    /**
     * Host, and a device that took a group copy: what the group owner approved and the device has
     * not yet taken, a group state with its number, or an owner key update with its recovery key
     * proof. Written before the group copy (format 11.3, 11.4).
     */
    CPB_RECORD_APPROVED_CHANGE = 32,
    /**
     * Host, and a device that took a group copy: the group copy with the last approved group state
     * or owner key update, which the application saves outside this device. The bytes are the
     * GroupCopy message itself, from its message header on, with nothing before it (format 11.5).
     * It holds every display name and no private key. cpb_core_take_group_copy takes these bytes as
     * they are on the device that is to become the host; cpb_core_load_record refuses it with
     * CPB_STATUS_INVALID_ARGUMENT.
     */
    CPB_RECORD_GROUP_COPY = 33,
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
     * A new session began and was announced. It comes after CPB_EVENT_TRANSFER_ENDED of every
     * transfer of the session before.
     */
    CPB_EVENT_SESSION_STARTED = 0,
    /**
     * The core now holds a group state certificate of the group state it holds, taken in this
     * session, and may open transfers (goal 9), a group member also to other devices than the host.
     * A new session or a later group state ends this, and the event comes again with the next such
     * certificate; when one packet brings both, it comes after CPB_EVENT_GROUP_STATE_ACCEPTED. The
     * host holds the last one it issued, also in the new session after an owner key update made on
     * it (format C.1); until it holds a group state of the new epoch, it opens none to a group
     * member of that epoch (CPB_STATUS_NOT_READY, format 9.5).
     */
    CPB_EVENT_READY = 1,
    /**
     * The core accepted a newer group state: number, epoch, role, own display name, the group's
     * display name and the application data hash. A HostLine carries no names (format 7.4): after
     * one, both are empty, and CPB_EVENT_GROUP_DISPLAY_NAMES gives them later.
     */
    CPB_EVENT_GROUP_STATE_ACCEPTED = 2,
    /**
     * The display names of the group and of the device in the group state the core holds, checked
     * against the hashes in it (goal 2, format 6.3). The core reports them once after every start,
     * when its first session has taken a group state with its names from the records, and to a
     * group member once when the host has given them for a group state whose
     * CPB_EVENT_GROUP_STATE_ACCEPTED gave none.
     */
    CPB_EVENT_GROUP_DISPLAY_NAMES = 25,
    /**
     * The core moved to the next epoch by an owner key update that came on its own or in a group
     * copy, once for each update (goal 10). A core that reaches a later epoch with a HostLine or a
     * group state update packet reports only CPB_EVENT_GROUP_STATE_ACCEPTED, which gives the epoch.
     */
    CPB_EVENT_EPOCH_CHANGED = 3,
    /**
     * The core discarded a group state with the epoch, the number and the owner key of the one it
     * holds, and with a valid owner signature, that is another group state: the owner key of the
     * epoch is stolen or the group owner has made an error. The core keeps the group state it holds
     * and goes on. Given at most once for each group state the core holds, until a restart (goal 2,
     * format 7.4, 9.7).
     */
    CPB_EVENT_CONFLICTING_GROUP_STATE = 24,
    /**
     * A session of a device linked by a permission, or of the host, is now held; transfers with it
     * can begin.
     */
    CPB_EVENT_PEER_SESSION_STARTED = 4,
    /**
     * The display name of a device the core exchanges packets with, checked against the hash in its
     * line. It is for people: no function waits for it, and transfers with the device can come
     * before it (format 9.15).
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
     * A transfer ended before its last packet; the application starts it again (goal 3). It comes
     * before another transfer gets the number and before CPB_EVENT_STOPPED.
     */
    CPB_EVENT_TRANSFER_ENDED = 8,
    /**
     * A group state certificate suspended or released a group member, this device included (goal
     * 9). A later group state ends every suspension; only CPB_EVENT_GROUP_STATE_ACCEPTED reports
     * that.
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
     * owner removed it (goals 2, 8 and 10). It is the last event of the core; the ends of the
     * transfers that were not finished come before it.
     */
    CPB_EVENT_STOPPED = 11,
    /**
     * Group member: the host reported that it cannot bring the device to the current epoch, and the
     * core waits for the missing owner key updates, from anyone. It goes on otherwise;
     * cpb_core_state shows that it waits. Reported once until the core moves to a later epoch,
     * takes a later group state or restarts (goal 10, format 9.8).
     */
    CPB_EVENT_UPDATE_UNAVAILABLE = 23,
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
     * Host: a new device was bootstrapped and its admission request waits for the decision of the
     * group owner (format 8.5). After each start it comes again for every request the host holds.
     */
    CPB_EVENT_ADMISSION_REQUEST_HELD = 14,
    /**
     * Host: a bootstrapping code closed; the detail names the code and says why: used, its time
     * passed, a short code failed its checks, the application revoked it or the host took the group
     * closure, or the owner key was updated on the host that issued it (format 6.6, 8.1, 8.6).
     */
    CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED = 15,
    /**
     * A group state certificate revoked the key of another device or no longer revokes it: while it
     * is revoked, the core deals with that device as with a suspended one (goal 8, format 6.7).
     */
    CPB_EVENT_KEY_REVOCATION_CHANGED = 18,
    /**
     * New device: an attempt with its short bootstrapping code failed, also one in progress when
     * the window closed; the detail gives the counts (format 8.6).
     */
    CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED = 19,
    /**
     * New device: the window for its short bootstrapping code closed; the detail says why (format
     * 8.6).
     */
    CPB_EVENT_SHORT_CODE_WINDOW_CLOSED = 20,
    /**
     * Former host: the core took an owner key update that was not made on it, or a HostLine whose
     * group state names another host (format 6.5, 7.4, 11.6), and stopped being the host at once,
     * as D-Bus tells a connection with NameLost. It bootstraps no device and issues no group state
     * certificate. The core goes on as a group member; if a group state it took does not name the
     * device, CPB_EVENT_STOPPED follows with CPB_STOP_REMOVED.
     */
    CPB_EVENT_HOST_LOST = 21,
    /**
     * Host: the core took the group closure of the group state it hosts. It does not stop: from
     * then on, also after a restart, it only brings group members that fell behind to the epoch of
     * the group closure and gives them the group closure; it takes no group state, HostLine or
     * packet, and every function that would send a transfer, bootstrap a device or issue a group
     * state certificate returns CPB_STATUS_GROUP_CLOSED (goal 10, format 6.6). The core deletes the
     * admission requests it held and closes every bootstrapping code that was open:
     * CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED of each code comes before this event.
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

/* ------------------------------------------------------------ opaque objects */

/**
 * The state of one CPB logical device in one group. It lives in memory the application gives to
 * cpb_core_init.
 */
typedef struct cpb_core cpb_core;

/* ---------------------------------------------------------------- structures */

/**
 * A byte string the core lends to the application. The bytes stay valid until the next call into
 * the same object.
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
    /**
     * The seed of an owner key pair (cpb_make_owner_key_pair_from_seed).
     */
    uint32_t owner_key_seed;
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
 * An application data hash (format 5), copied into the structure that holds it.
 */
typedef struct cpb_application_data_hash {
    /**
     * Nh of the cipher suite, at most CPB_MAX_HASH_LENGTH; 0 for none.
     */
    uint8_t length;
    /**
     * The hash.
     */
    uint8_t bytes[CPB_MAX_HASH_LENGTH];
} cpb_application_data_hash;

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
 * its last part, with cpb_core_confirm_store.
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
     * The version of the form of the record, which its bytes also begin with; 0 for
     * CPB_RECORD_GROUP_COPY, whose bytes carry the version of the message format. For the
     * application's information only.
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
 * What happened and why. Every error a function returns from a call that can change a core, and
 * every message the core discards, has one (api.md 9.2). The two texts it points to are static text
 * of the library, valid in the run of the program that made the record.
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
     * The place in the source of the library that made the record, as static text: the name of the
     * file, without its folders, and the line; never personal data.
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
     * host. A group member without room for one more discards the announcement with
     * CPB_CHECK_CAPACITY; if it holds sessions of devices that have not shown their line in the
     * group state it holds, it forgets them and begins a new session (format 7.5).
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
     * The most group members of a group the core can host, at most 65535; 0 if the device never
     * hosts. A larger value gives CPB_STATUS_INVALID_ARGUMENT from cpb_core_memory_size and
     * cpb_core_init, and one above 0 CPB_STATUS_NOT_BUILT in a build without the host
     * (cpb_build_features).
     */
    uint32_t max_hosted_members;
    /**
     * Host: owner key updates it keeps (format 13.3), at least 2 on a core that can host
     * (max_hosted_members above 0): a smaller value there gives CPB_STATUS_INVALID_ARGUMENT from
     * cpb_core_memory_size and cpb_core_init. CPB_DEFAULT_KEPT_OWNER_KEY_UPDATES unless the build
     * chooses otherwise.
     */
    uint32_t kept_owner_key_updates;
    /**
     * Host: Groups of earlier epochs it keeps, to serve members of those epochs (format 13.3).
     */
    uint32_t max_hosted_epochs;
    /**
     * Host: admission requests it holds until the group owner decides on them (format 8.5).
     */
    uint32_t max_admission_requests;
    /**
     * Bootstrapping codes open at once.
     */
    uint32_t max_bootstrapping_codes;
    /**
     * Copied key evidence or references the core holds about other devices; evidence about the own
     * key of the device needs no place here.
     */
    uint32_t max_copied_keys;
    /**
     * The longest part of a message or record the core lends at once, at least 1 byte.
     */
    uint32_t max_message_part;
    /**
     * Messages, records and events waiting to be polled, at least 3: the core queues the three
     * records of a group state it takes at once. A smaller value gives CPB_STATUS_INVALID_ARGUMENT
     * from cpb_core_memory_size and cpb_core_init.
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
     * The host number of the group state certificate it holds, for the host the last one it issued;
     * for a group member 0 until it has taken one in the epoch it is in.
     */
    uint32_t host_number;
    /**
     * The boot count of the current session, or after a start and until the next session begins
     * that of the last one; 0 before the first.
     */
    uint32_t boot_count;
    /**
     * A group member holds a group state certificate of the group state it holds, taken in this
     * session; the host holds the last one it issued and has a session (goal 9). False on a device
     * without a session (api.md 4.2) and once the core has stopped.
     */
    bool ready;
    /**
     * The host suspended this device's outgoing transfers (goal 9).
     */
    bool suspended;
    /**
     * The host reported that it no longer keeps the owner key updates this device needs to reach
     * the current epoch; the core waits for them (goal 10, format 9.8).
     */
    bool waits_for_owner_key_updates;
    /**
     * This device.
     */
    cpb_key_reference device;
    /**
     * Grows by one with every event.
     */
    uint64_t state_version;
    /**
     * The devices whose sessions the core holds now; cpb_core_get_peer gives each.
     */
    uint32_t peer_count;
    /**
     * The application data hash of the group state the core holds, also after a restart; length 0
     * if it holds none (format 5, 6.1).
     */
    cpb_application_data_hash application_data_hash;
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
     * The core checked evidence that its key is copied and deals with it no more; display_name is
     * then empty, and boot_count, last_received and address_count are 0.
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
     * Data packets the core takes now without CPB_STATUS_BLOCKED; the length of the transfer does
     * not limit it.
     */
    uint32_t writable_packets;
    /**
     * The lowest packet number the application has not yet given, from 1; a number at least
     * receive_window below the highest one given counts as given.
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
 * Detail of CPB_EVENT_GROUP_STATE_ACCEPTED, CPB_EVENT_GROUP_DISPLAY_NAMES, CPB_EVENT_EPOCH_CHANGED
 * and CPB_EVENT_CONFLICTING_GROUP_STATE. For the last it describes the group state the core holds,
 * not the one it discarded.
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
     * The device's display name, UTF-8; empty while the core does not hold it.
     */
    cpb_bytes own_display_name;
    /**
     * The group's display name, UTF-8; empty while the core does not hold it.
     */
    cpb_bytes group_display_name;
    /**
     * The application data hash of the group state the core holds, Nh bytes; empty if it holds none
     * (format 5, 6.1).
     */
    cpb_bytes application_data_hash;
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
     * Failed attempts: with SPAKE2+ those in this window, with SESPAKE all those with this code. At
     * CPB_MAX_SHORT_CODE_FAILURES the window closes with CPB_SHORT_CODE_SPENT.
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
 * The detail of an event; the kind of the event says which member is valid. For an event that no
 * member names, all bytes are zero, and so are the bytes past the member that is valid.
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
     * For CPB_EVENT_GROUP_STATE_ACCEPTED, CPB_EVENT_GROUP_DISPLAY_NAMES, CPB_EVENT_EPOCH_CHANGED
     * and CPB_EVENT_CONFLICTING_GROUP_STATE.
     */
    cpb_event_group_state group_state;
    /**
     * For CPB_EVENT_PEER_SESSION_STARTED, CPB_EVENT_PEER_DISPLAY_NAME,
     * CPB_EVENT_SUSPENSION_CHANGED, whose device may be this one, CPB_EVENT_COPIED_KEY_EVIDENCE,
     * CPB_EVENT_KEY_REVOCATION_CHANGED and CPB_EVENT_KEY_DROPPED.
     */
    cpb_event_device device;
    /**
     * For CPB_EVENT_STOPPED.
     */
    cpb_event_stopped stopped;
    /**
     * For CPB_EVENT_BOOTSTRAPPED, CPB_EVENT_ADMISSION_REQUEST_HELD and
     * CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED.
     */
    cpb_event_bootstrapping bootstrapping;
    /**
     * For CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED and CPB_EVENT_SHORT_CODE_WINDOW_CLOSED.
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
 * A new device that the host has bootstrapped and that waits for the decision of the group owner
 * (format 8.5).
 */
typedef struct cpb_admission_request {
    /**
     * sizeof(cpb_admission_request), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The key reference of the new device.
     */
    cpb_key_reference device;
    /**
     * Its public key.
     */
    cpb_bytes device_key;
    /**
     * The name it proposed; it decides nothing.
     */
    cpb_bytes proposed_display_name;
    /**
     * The code number of its bootstrapping code (format 8.2), which names the request for
     * cpb_core_draft_add_member and cpb_core_drop_admission_request; the application gives them a
     * copy of it (api.md 2.6).
     */
    cpb_bytes code_number;
    /**
     * The note the application kept with that code (cpb_core_set_code_note), also after a restart;
     * empty if it kept none.
     */
    cpb_bytes code_note;
} cpb_admission_request;

/**
 * A group state that the core holds with all its lines, or the draft (format 6.1, 6.4).
 * cpb_core_get_group_state_line gives each line.
 */
typedef struct cpb_group_state {
    /**
     * sizeof(cpb_group_state), set by the caller.
     */
    uint32_t struct_size;
    /**
     * Its epoch; for the draft, the epoch the core holds.
     */
    uint16_t epoch;
    /**
     * Its number; 0 for the draft, which has none yet.
     */
    uint32_t group_state_number;
    /**
     * Its application data hash (format 5).
     */
    cpb_application_data_hash application_data_hash;
    /**
     * The display name of the group; empty in a draft that has none yet.
     */
    cpb_bytes group_name;
    /**
     * The number of its lines, one for each group member.
     */
    uint16_t line_count;
    /**
     * Its maximum session lifetime, in seconds (format 6.1); 0 in a draft that has none yet.
     */
    uint32_t max_session_lifetime;
} cpb_group_state;

/**
 * One line of a group state that the core holds with all its lines, or of the draft (format 6.2,
 * 6.3).
 */
typedef struct cpb_group_state_line {
    /**
     * sizeof(cpb_group_state_line), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The key reference of the device.
     */
    cpb_key_reference device;
    /**
     * Its display name.
     */
    cpb_bytes display_name;
    /**
     * It is the host of this group state; in the draft, this device.
     */
    bool is_host;
} cpb_group_state_line;

/**
 * Lines one after another that a group member may all send transfers to, or none of them (format
 * 6.2).
 */
typedef struct cpb_permission_run {
    /**
     * sizeof(cpb_permission_run), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The sender may send transfers to these lines.
     */
    bool allowed;
    /**
     * The number of lines from the first receiver on with the same answer, at least 1. The line of
     * the sender itself is counted to the lines beside it, and alone gives false.
     */
    uint16_t receiver_count;
} cpb_permission_run;

/**
 * A signature the core needs from a key it does not hold: a key of the group owner, or the device
 * key held outside the library (CPB_KEY_EXTERNAL). The application answers it with
 * cpb_core_supply_signature or cpb_core_cancel_signature_request, at any later time; the core goes
 * on with everything else meanwhile.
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
     * The suite of the signing key: its device signature algorithm for the device key, its owner
     * signature algorithm for a key of the group owner (format 4.9).
     */
    cpb_cipher_suite cipher_suite;
    /**
     * Which key signs.
     */
    cpb_signing_key signing_key;
    /**
     * The public key that signs, so that the application finds the private key; for the owner key
     * and the recovery key, the one the application gave with the call that needs the signature.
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

/* ------------------------------------- Common definitions ------------------------------------- */

/**
 * Version, status codes, diagnostics, the types of the core, and the functions that take no core.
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
 * version of the interface. For a number that is no status it is CPB_ERROR_CLASS_UNRECOVERABLE.
 * Thread-safe: may be called from any thread at any time.
 *
 * @param status The status.
 */
cpb_error_class cpb_status_class(cpb_status status);

/**
 * A short polite message for a status, as static English text, for people; "Unknown status." for a
 * number that is no status. Thread-safe: may be called from any thread at any time.
 *
 * @param status The status.
 */
const char *cpb_status_text(cpb_status status);

/**
 * Writes a description of a log record for people, NUL-terminated. In release mode it is the short
 * message of the status; in debug mode the cause follows under it: status, check, section and
 * underlying code. A record made in debug mode is one that cpb_core_poll_log or cpb_core_last_error
 * filled in the same run of the program, unchanged: for it the call reads the texts that section
 * and source_location point to; for a record made in release mode it reads neither (api.md 9.3).
 * Thread-safe: may be called from any thread at any time.
 *
 * @param record The record, as the library filled it.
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

/**
 * Makes an owner key pair of a cipher suite from random bytes, for a group owner who keeps the key
 * as bytes: an owner key, a recovery key or the confirming key of epoch 0. The library keeps
 * neither key and wipes its working memory before it returns. The private key is in the form of the
 * library and begins with the version of that form, as a record does; cpb_sign_with_owner_key takes
 * it. A buffer that is too small gives CPB_STATUS_BUFFER_TOO_SMALL and the lengths needed; fewer
 * random bytes than CPB_MIN_ENTROPY_LENGTH give CPB_STATUS_NEEDS_ENTROPY. Thread-safe: may be
 * called from any thread at any time.
 *
 * @param cipher_suite The cipher suite of the group.
 * @param random_bytes Bytes from a random source suited for keys, used once.
 * @param random_length Their number, at least CPB_MIN_ENTROPY_LENGTH.
 * @param private_key Receives the private key.
 * @param private_key_capacity The size of the buffer.
 * @param private_key_length Receives the length of the private key.
 * @param public_key Receives the public key, Nko bytes.
 * @param public_key_capacity The size of the buffer; owner_public_key of cpb_get_suite_lengths is
 *     enough.
 * @param public_key_length Receives the length of the public key.
 */
cpb_status cpb_make_owner_key_pair(
    cpb_cipher_suite cipher_suite,
    const uint8_t *random_bytes,
    size_t random_length,
    uint8_t *private_key,
    size_t private_key_capacity,
    size_t *private_key_length,
    uint8_t *public_key,
    size_t public_key_capacity,
    size_t *public_key_length);

/**
 * Makes the owner key pair that a seed determines (api.md 8.1), for a group owner who keeps the
 * seed in place of the private key. The same seed gives the same key pair in every version and
 * every build of the library. The library keeps neither the seed nor a key and wipes its working
 * memory before it returns; the form of the keys and a buffer that is too small are as for
 * cpb_make_owner_key_pair. CPB_STATUS_INVALID_ARGUMENT for a seed of another length than the cipher
 * suite sets, or one that is outside the range of its private keys: the application takes another
 * seed. The seed comes from a random source suited for keys and is kept as a private key is (FIPS
 * 204, 3.6.3); FIPS 204 and FIPS 205 leave making a key pair from a given seed to testing, so a
 * build that needs validation against them leaves this function out, with its part of the library
 * (CPB_BUILD_FEATURE_KEY_IN_LIBRARY). Thread-safe: may be called from any thread at any time.
 *
 * @param cipher_suite The cipher suite of the group.
 * @param seed The seed: bytes from a random source suited for keys, as secret as the private key.
 * @param seed_length Its length, owner_key_seed of cpb_get_suite_lengths.
 * @param private_key Receives the private key.
 * @param private_key_capacity The size of the buffer.
 * @param private_key_length Receives the length of the private key.
 * @param public_key Receives the public key, Nko bytes.
 * @param public_key_capacity The size of the buffer; owner_public_key of cpb_get_suite_lengths is
 *     enough.
 * @param public_key_length Receives the length of the public key.
 */
cpb_status cpb_make_owner_key_pair_from_seed(
    cpb_cipher_suite cipher_suite,
    const uint8_t *seed,
    size_t seed_length,
    uint8_t *private_key,
    size_t private_key_capacity,
    size_t *private_key_length,
    uint8_t *public_key,
    size_t public_key_capacity,
    size_t *public_key_length);

/**
 * Signs the content of a signature request with a private key of the group owner that the
 * application gives as bytes. The key is in the memory of the library only during the call, and the
 * library wipes its working memory before it returns. CPB_STATUS_INVALID_ARGUMENT for a key of
 * another cipher suite or form; fewer random bytes than CPB_MIN_ENTROPY_LENGTH give
 * CPB_STATUS_NEEDS_ENTROPY. Thread-safe: may be called from any thread at any time.
 *
 * @param cipher_suite The cipher_suite of the request.
 * @param private_key The private key, as cpb_make_owner_key_pair or
 *     cpb_make_owner_key_pair_from_seed gave it.
 * @param private_key_length Its length.
 * @param random_bytes Bytes from a random source suited for keys, used once, for the random value
 *     of a signature.
 * @param random_length Their number, at least CPB_MIN_ENTROPY_LENGTH.
 * @param content The signed_content of the request.
 * @param content_length Its length.
 * @param signature Receives the signature, Nso bytes.
 * @param signature_capacity The size of the buffer; owner_signature of cpb_get_suite_lengths is
 *     enough.
 * @param signature_length Receives the length of the signature.
 */
cpb_status cpb_sign_with_owner_key(
    cpb_cipher_suite cipher_suite,
    const uint8_t *private_key,
    size_t private_key_length,
    const uint8_t *random_bytes,
    size_t random_length,
    const uint8_t *content,
    size_t content_length,
    uint8_t *signature,
    size_t signature_capacity,
    size_t *signature_length);

/* ----------------------------------- The CPB logical device ----------------------------------- */

/**
 * One core per device and group: a group member, the host on which the group owner manages the
 * group, or a new device. The role follows from the group state the core holds.
 */

/**
 * Computes the memory a core with this configuration needs. The application allocates it, aligned
 * to CPB_MEMORY_ALIGNMENT, and keeps it for the life of the core. Thread-safe: may be called from
 * any thread at any time.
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
 * Gives back one part of a record the core asked to store before. Called after init and before any
 * other call that acts in the group, once for every record the application holds, parts in order.
 * CPB_RECORD_GROUP_COPY is not given back: it gives CPB_STATUS_INVALID_ARGUMENT. A record of an
 * earlier form is read as it is; one of a later form than the library reads, or of a kind it does
 * not know, gives CPB_STATUS_RECORD_TOO_NEW (api.md 5.2), and parts out of order give
 * CPB_STATUS_INVALID_ARGUMENT. After a record that it refused with CPB_STATUS_RECORD_TOO_NEW,
 * CPB_STATUS_INVALID_RECORD or CPB_STATUS_UNSUPPORTED_CIPHER_SUITE, the core goes no further: later
 * calls, the poll functions among them, give CPB_STATUS_WRONG_STATE, except cpb_core_get_state,
 * cpb_core_poll_log, cpb_core_last_error and cpb_core_wipe; a function of a part that the build
 * leaves out gives CPB_STATUS_NOT_BUILT then too. Once the core has made its device key or was
 * named it, no record is given back: the call gives CPB_STATUS_WRONG_STATE. A record that only a
 * host keeps gives CPB_STATUS_NOT_BUILT in a build without the host. Not thread-safe: call it for
 * one object from one thread at a time.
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
 * Copies the public key of the device, for example for a bootstrapping code that names it (format
 * 8.1). Not thread-safe: call it for one object from one thread at a time.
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
 * Ends the current session, if any, and begins a new one: raises the boot count and, if this
 * startup has not yet done so, makes a new random seed, queues both as one record, and announces
 * the session once the application confirms the record (format 15). Called at every start, and when
 * the application ends a session early. On a host without a group state it gives
 * CPB_STATUS_WRONG_STATE: that core begins its first session when it takes a group state as its
 * host (format 11.2). While the table of records is full it gives CPB_STATUS_CAPACITY and begins
 * none: the session before goes on until its lifetime ends (api.md 4.2), and the application calls
 * again once records are confirmed. Not thread-safe: call it for one object from one thread at a
 * time.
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
 * message the application holds whole is one part with offset 0. A long one, such as a HostLine,
 * may come in parts in order; the core reads it as a stream (format 13.3). A part with offset 0
 * begins a new message and drops one that is not yet whole. A part out of order, or past the end of
 * the message, gives CPB_STATUS_INVALID_ARGUMENT and changes nothing: the message can go on.
 * Whether the core takes a message, the status of its last part says. Not thread-safe: call it for
 * one object from one thread at a time.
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
 * bootstrapping code closes. A session ends at its lifetime also when the next one has no room yet;
 * the call gives CPB_STATUS_OK then, and the next session begins by itself once there is room
 * (api.md 4.2). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 */
cpb_status cpb_core_handle_timeout(cpb_core *core, uint64_t now);

/**
 * Gives the time at which the application calls cpb_core_handle_timeout, or CPB_STATUS_EMPTY if
 * there is none. While a record, an event or a message waits to be polled, it is the time the
 * application gave last (api.md 3.2). It takes nothing out of a queue: called again without another
 * call in between, it gives the same time. Not thread-safe: call it for one object from one thread
 * at a time.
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
 * the core send what depends on it (assumptions 4, 5 and 6). The report of a failed write is a call
 * that succeeds: it returns CPB_STATUS_OK and queues a log record at level CPB_LOG_WARNING. Not
 * thread-safe: call it for one object from one thread at a time.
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
 * Gives the next content to sign with a key the core does not hold, or CPB_STATUS_EMPTY. Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param request Receives the request.
 */
cpb_status cpb_core_poll_signature_request(cpb_core *core, cpb_signature_request *request);

/**
 * Gives the signature for a request; what waits for it then goes on. The core verifies each
 * signature of the group owner before it stores or sends anything made with it: one that does not
 * verify gives CPB_STATUS_INVALID_ARGUMENT, changes nothing, and the request stays open (format
 * 11.1). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param request_id The request_id.
 * @param signature The signature: Nsd bytes with the device key, Nso bytes with a key of the group
 *     owner.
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
 * unannounced until cpb_core_start_session. What the group owner was asked to sign is not made: a
 * draft stays as it is, and the group and its owner key do not change. Not thread-safe: call it for
 * one object from one thread at a time.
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
 * ready and not suspended; to the host a group member that is not ready may open one too (format
 * 9.5). The transfer takes a place among max_open_transfers until it ends, its last packet is sent,
 * or the application cancels it (cpb_core_cancel_transfer); with no place free it returns
 * CPB_STATUS_CAPACITY, and so it does while the end of the transfer that had the number before is
 * not reported yet (api.md 6.1). A length of 0 gives CPB_STATUS_INVALID_ARGUMENT. When the session
 * has no transfer number left, the call gives CPB_STATUS_NUMBER_EXHAUSTED and the core begins a new
 * session (format 13.2). Not thread-safe: call it for one object from one thread at a time.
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
 * so it can send a lost packet again; the core refuses a number beyond the declared length and,
 * once the packet marked last is sent, every further packet of the transfer, a repeated one
 * included. A packet number of 0, a payload longer than CPB_MAX_PAYLOAD_LENGTH, and the mark of the
 * last packet on a number not above every one given give CPB_STATUS_INVALID_ARGUMENT. When its
 * queue is full it returns CPB_STATUS_BLOCKED, for which it queues no log record, and later reports
 * CPB_EVENT_TRANSFER_WRITABLE. Not thread-safe: call it for one object from one thread at a time.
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
 * The limit of a transfer is fixed when its setup packet is accepted. The core holds a limited
 * number of such limits and gives CPB_STATUS_CAPACITY when it has no room for one more; a limit
 * equal to default_receive_limit takes none. Not thread-safe: call it for one object from one
 * thread at a time.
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
 * and sends it (goal 9). The suspension is in force once that certificate is signed and its record
 * confirmed (api.md 7.1). Not thread-safe: call it for one object from one thread at a time.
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
 * (format 8.1). CPB_STATUS_CAPACITY if max_bootstrapping_codes places are taken; a closed code may
 * hold its place until the application takes events. Not thread-safe: call it for one object from
 * one thread at a time.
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
 * bus, and keeps it open for a limited time (format 8.1). A code with the number of an admission
 * request the host holds gives CPB_STATUS_INVALID_ARGUMENT, with CPB_CHECK_ONCE in the log record.
 * A code of a later minor version whose tail is longer than the format allows (format 3.3) gives
 * CPB_STATUS_CAPACITY. Not thread-safe: call it for one object from one thread at a time.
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
 * this device issued, and sends the new device announcement (format 8.2). A code that names the key
 * of another device gives CPB_STATUS_INVALID_ARGUMENT; so does a code whose Group names its own
 * confirming key as its recovery key (format 6.5), with CPB_CHECK_RECOVERY_KEY in the log record. A
 * code of a later minor version whose tail is longer than the format allows (format 3.3) gives
 * CPB_STATUS_CAPACITY. In each of these cases nothing is sent and nothing changes. The proposed
 * display name goes to the host in the bootstrap acknowledgement. Not thread-safe: call it for one
 * object from one thread at a time.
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
 * reports CPB_EVENT_SHORT_CODE_WINDOW_CLOSED with CPB_SHORT_CODE_CLOSED_EARLY (format 8.6). With no
 * window open it gives CPB_STATUS_SHORT_CODE_WINDOW_CLOSED. Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 */
cpb_status cpb_core_close_short_code_window(cpb_core *core, uint64_t now);

/**
 * Host: takes the digits of a short bootstrapping code that a person entered, directly or through a
 * group member that conveys it, for one bootstrapping and a limited time, and answers the next
 * ShortCodeAnnouncement with them. It closes the code after CPB_MAX_SHORT_CODE_FAILURES failed
 * checks, and in suite 0x0005 also after CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW in a row, until a
 * person types it again (format 8.6). Not thread-safe: call it for one object from one thread at a
 * time.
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
 * with CPB_CODE_REVOKED (format 8.1, 8.6). The place of the code is then free for a new one, unless
 * a code that closed earlier in it is still to be reported. CPB_STATUS_INVALID_ARGUMENT for a
 * number of no open code, also of one that has closed already; CPB_STATUS_GROUP_CLOSED on the host
 * after the group closure. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param code_id The number the issue, accept or enter function gave the code.
 */
cpb_status cpb_core_revoke_bootstrapping_code(cpb_core *core, uint64_t now, uint32_t code_id);

/**
 * Host: keeps a note with an open bootstrapping code of any kind, in place of the one kept with it
 * before, such as who brought the code. When a new device is bootstrapped with the code, the note
 * is part of the record of its admission request from the first write on, and
 * cpb_core_get_admission_request gives it back, also after a restart (format 8.5). The core does
 * not read the note and sends it to no device; the record is not secret, so the note holds no
 * secret. The application calls this right after the issue, accept or enter function that gave the
 * number, before it gives the core another message: no new device can have used the code by then.
 * The note is erased with the code, and with the admission request. CPB_STATUS_INVALID_ARGUMENT,
 * with nothing changed, for a number of no open code, also of one that was used or has closed, and
 * for a longer note than CPB_MAX_CODE_NOTE_LENGTH; CPB_STATUS_GROUP_CLOSED on the host after the
 * group closure. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param code_id The number the issue, accept or enter function gave the code.
 * @param note The note; may be NULL with a length of 0, which leaves the code without a note.
 * @param length Its length, at most CPB_MAX_CODE_NOTE_LENGTH.
 */
cpb_status cpb_core_set_code_note(
    cpb_core *core,
    uint32_t code_id,
    const uint8_t *note,
    size_t length);

/**
 * Creates a group on a new device, which will be its first host (format 11.2). The core makes the
 * Group of epoch 0 and asks the recovery key for the recovery key proof of that Group. Once that
 * signature is given and the records are confirmed, the core is a host without a group state: the
 * group owner begins a draft, adds this device and approves the first group state. A recovery key
 * that is the confirming key of epoch 0 gives CPB_STATUS_INVALID_ARGUMENT, with
 * CPB_CHECK_RECOVERY_KEY in the log record, and asks for no signature (format 6.5).
 * CPB_STATUS_WRONG_STATE on a core that holds a group. Not thread-safe: call it for one object from
 * one thread at a time.
 *
 * @param core The core.
 * @param cipher_suite The cipher suite of the group, that of the device key.
 * @param confirming_key The public confirming key of epoch 0, Nko bytes: a key made for this alone,
 *     which confirms the owner key in the first approval (format 6.10).
 * @param confirming_key_length Its length.
 * @param recovery_key The public recovery key, Nko bytes.
 * @param recovery_key_length Its length.
 */
cpb_status cpb_core_create_group(
    cpb_core *core,
    cpb_cipher_suite cipher_suite,
    const uint8_t *confirming_key,
    size_t confirming_key_length,
    const uint8_t *recovery_key,
    size_t recovery_key_length);

/**
 * Gives a device that is to become the host one part of a group copy, parts in order (format 11.5,
 * 11.6). The core takes the copy only if the public recovery key given with it signed the recovery
 * key proof of the copy; the group owner then updates the owner key on this device and approves a
 * group state on it. A new device is from the copy on a host without a group state; a group member
 * and a bootstrapped device keep their role until the owner key is updated. A copy that fails a
 * check gives CPB_STATUS_DISCARDED and changes nothing; the log record names the check. A copy
 * whose later group state has no line of a group member is not taken: the group owner has removed
 * it. The host, a host without a group state, a core that holds something approved and not yet
 * taken, one that still deletes what it held as the host, and one whose records of an earlier copy
 * are not all confirmed take no copy: CPB_STATUS_WRONG_STATE. A core whose limits cannot hold the
 * full group state of the copy, or that cannot hold a tail of a later minor version in a message of
 * the copy (format 3.3), gives CPB_STATUS_CAPACITY and takes nothing; the copy itself is not at
 * fault. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param copy_length The length of the whole copy.
 * @param offset The position of this part.
 * @param bytes The bytes of this part.
 * @param length Their number.
 * @param recovery_key The public recovery key that the group owner holds, Nko bytes, the same with
 *     every part.
 * @param recovery_key_length Its length.
 */
cpb_status cpb_core_take_group_copy(
    cpb_core *core,
    uint64_t now,
    uint64_t copy_length,
    uint64_t offset,
    const uint8_t *bytes,
    size_t length,
    const uint8_t *recovery_key,
    size_t recovery_key_length);

/**
 * Host: gives one of the admission requests the core holds, by its position in the order of
 * bootstrapping, or CPB_STATUS_EMPTY past the last (format 8.5). Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param core The core.
 * @param position The position, from 0.
 * @param request Receives the request.
 */
cpb_status cpb_core_get_admission_request(
    const cpb_core *core,
    uint32_t position,
    cpb_admission_request *request);

/**
 * Host: the group owner refuses a new device; the core deletes its admission request (format 8.5)
 * and, if the draft has a line for the device, first removes that line as
 * cpb_core_draft_remove_member does. The request is given no more from this call on; its code
 * number stays taken until the deletion of its record is confirmed (api.md 7.2).
 * CPB_STATUS_INVALID_ARGUMENT if the core holds no request with this code number.
 * CPB_STATUS_WRONG_STATE, with nothing changed, for a device named by a group state that the group
 * owner approved and the core has not yet taken. Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param core The core.
 * @param code_number The code number of the request, Nh bytes.
 * @param length Its length.
 */
cpb_status cpb_core_drop_admission_request(
    cpb_core *core,
    const uint8_t *code_number,
    size_t length);

/**
 * Host: begins a draft of the next group state from the one the core hosts, or, on a host without a
 * group state, from the one of the group copy it took: the same lines, permissions, display names,
 * session lifetime and application data hash. The host of the draft is this device (format 11.3). A
 * draft begun before is dropped. On a device that created the group the draft begins empty: the
 * application adds this device and sets the maximum session lifetime and the display name of the
 * group; the application data hash is Nh zero bytes until it sets one. CPB_STATUS_WRONG_STATE while
 * something the group owner approved is not yet taken, and after a group copy until the owner key
 * is updated (format 11.6). Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 */
cpb_status cpb_core_draft_begin(cpb_core *core);

/**
 * Adds a line for a device, with its display name, after the last line: a new device whose
 * admission request the core holds, or, on a host without a group state, this device itself.
 * Devices added one after another stand in adjacent lines, so a role is a range of lines.
 * CPB_STATUS_INVALID_ARGUMENT if the core holds no such request or the draft has a line for the
 * device; CPB_STATUS_CAPACITY if the draft has as many lines as the limits of the core allow, since
 * this device hosts it. A display name that is not UTF-8 gives CPB_STATUS_INVALID_ARGUMENT. Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param code_number The code number of the admission request, Nh bytes; NULL for this device
 *     itself.
 * @param code_number_length Its length, or 0.
 * @param display_name UTF-8, 1 to CPB_MAX_DISPLAY_NAME_LENGTH bytes.
 * @param name_length Its length.
 * @param line_index Receives the line index.
 */
cpb_status cpb_core_draft_add_member(
    cpb_core *core,
    const uint8_t *code_number,
    size_t code_number_length,
    const uint8_t *display_name,
    size_t name_length,
    uint16_t *line_index);

/**
 * Removes the line of a device, with every permission to it and from it. The lines after it move up
 * by one. CPB_STATUS_INVALID_ARGUMENT for this device itself, which is the host of the draft. Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param device The device.
 */
cpb_status cpb_core_draft_remove_member(cpb_core *core, const cpb_key_reference *device);

/**
 * Gives the epoch, the number, the application data hash, the display name and the number of lines
 * of the group state the application chooses, and changes nothing. CPB_STATUS_WRONG_STATE if the
 * core does not hold that group state, as a group member does not, which holds only its own line
 * and the line of the host (format 6.4), and as no core does after a start before it has taken the
 * group from its records (api.md 5.3). Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param core The core.
 * @param source Which group state.
 * @param group_state Receives the group state.
 */
cpb_status cpb_core_get_group_state(
    const cpb_core *core,
    cpb_group_state_source source,
    cpb_group_state *group_state);

/**
 * Gives one line of the group state the application chooses, by its line index, or CPB_STATUS_EMPTY
 * past the last, and changes nothing. CPB_STATUS_WRONG_STATE as for cpb_core_get_group_state. Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param source Which group state.
 * @param line_index The line index, from 0 to line_count - 1 of cpb_group_state.
 * @param line Receives the line.
 */
cpb_status cpb_core_get_group_state_line(
    const cpb_core *core,
    cpb_group_state_source source,
    uint16_t line_index,
    cpb_group_state_line *line);

/**
 * Tells whether a group member may send transfers to a line of the group state the application
 * chooses, and how many lines from that one on have the same answer, and changes nothing. The line
 * after the run is the first receiver of the next call, up to line_count of cpb_group_state. With
 * the line of the host as the sender every answer is false, since the host sends to every group
 * member without a permission (format 6.2). CPB_STATUS_EMPTY for a line past the last;
 * CPB_STATUS_WRONG_STATE as for cpb_core_get_group_state. Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param core The core.
 * @param source Which group state.
 * @param sender_line The line index of the sender.
 * @param first_receiver_line The line index of the first receiver.
 * @param run Receives the answer and the number of lines that have it.
 */
cpb_status cpb_core_get_permissions(
    const cpb_core *core,
    cpb_group_state_source source,
    uint16_t sender_line,
    uint16_t first_receiver_line,
    cpb_permission_run *run);

/**
 * Gives the line index of a device in the draft, and changes nothing. CPB_STATUS_INVALID_ARGUMENT
 * if the draft has no line of the device. Not thread-safe: call it for one object from one thread
 * at a time.
 *
 * @param core The core.
 * @param device The device.
 * @param line_index Receives the line index.
 */
cpb_status cpb_core_draft_find_member(
    const cpb_core *core,
    const cpb_key_reference *device,
    uint16_t *line_index);

/**
 * Allows or forbids one sender to send transfers to a range of receivers, given by the first line
 * and the number of lines (goal 7). The format writes each set in its shortest form. Not thread-
 * safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param sender_line The line of the sender.
 * @param first_receiver_line The first line of the range.
 * @param receiver_count The number of lines in the range.
 * @param allowed Allow, or forbid.
 */
cpb_status cpb_core_draft_set_permissions(
    cpb_core *core,
    uint16_t sender_line,
    uint16_t first_receiver_line,
    uint16_t receiver_count,
    bool allowed);

/**
 * Sets the maximum session lifetime of the group (goal 8). Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param core The core.
 * @param seconds The lifetime in seconds, at least 1.
 */
cpb_status cpb_core_draft_set_session_lifetime(cpb_core *core, uint32_t seconds);

/**
 * Sets the display name of the group (goal 2). One that is not UTF-8 gives
 * CPB_STATUS_INVALID_ARGUMENT. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param display_name UTF-8, 1 to CPB_MAX_DISPLAY_NAME_LENGTH bytes.
 * @param name_length Its length.
 */
cpb_status cpb_core_draft_set_group_name(
    cpb_core *core,
    const uint8_t *display_name,
    size_t name_length);

/**
 * Sets the application data hash of the group state (format 5, 6.1). The core takes any value; Nh
 * zero bytes mean that there is no such data. CPB_STATUS_INVALID_ARGUMENT for a length other than
 * Nh of the cipher suite of the group. Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param core The core.
 * @param hash The hash.
 * @param hash_length Its length: hash of cpb_get_suite_lengths.
 */
cpb_status cpb_core_draft_set_application_data_hash(
    cpb_core *core,
    const uint8_t *hash,
    size_t hash_length);

/**
 * The group owner approves the draft (format 11.3). The core gives the group state its number
 * (format 6.1). In the first approval of an epoch it asks the confirming key for the signature of
 * the owner key confirmation (format 6.10); it then asks the owner key for the signature of the
 * group state. Then it asks to store CPB_RECORD_APPROVED_CHANGE and, once that is confirmed, the
 * group copy, CPB_RECORD_GROUP_COPY; and once the copy is confirmed it takes the group state as its
 * host, with the first group state certificate at once. It sends nothing of the group state before
 * that. CPB_STATUS_INVALID_ARGUMENT, with CPB_CHECK_OWNER_KEY in the log record, for an owner key
 * that format 11.3 excludes. CPB_STATUS_WRONG_STATE without a draft that holds a line of this
 * device, a session lifetime and the display name of the group. Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param owner_key The public owner key of the epoch, Nko bytes: a new one in the first approval of
 *     an epoch, the same in each later one.
 * @param owner_key_length Its length.
 */
cpb_status cpb_core_approve_draft(
    cpb_core *core,
    uint64_t now,
    const uint8_t *owner_key,
    size_t owner_key_length);

/**
 * The group owner moves the group to the next epoch, in which the first approval confirms a new
 * owner key (goal 10, format 6.5, 11.3, 11.4). The core asks for two signatures: of the recovery
 * key, for the owner key update that reveals it, and of the new recovery key, for its recovery key
 * proof. Then it asks to store CPB_RECORD_APPROVED_CHANGE and the group copy as
 * cpb_core_approve_draft does, takes the update once the copy is confirmed
 * (CPB_EVENT_EPOCH_CHANGED) and, on the host, sends it to all devices and closes the bootstrapping
 * codes that this host issued (CPB_CODE_OWNER_KEY_UPDATED). A group member or a bootstrapped device
 * that took a group copy then ends its session, sends nothing and becomes a host without a group
 * state (format 11.6); without such a copy it gives CPB_STATUS_NOT_HOST.
 * CPB_STATUS_NUMBER_EXHAUSTED in the last epoch, CPB_MAX_EPOCH. The update changes neither the
 * group members nor the permissions. A recovery key that is not the one the Group names, or a new
 * recovery key that is that same key, gives CPB_STATUS_INVALID_ARGUMENT, with
 * CPB_CHECK_RECOVERY_KEY in the log record, and asks for no signature. CPB_STATUS_CAPACITY, and
 * nothing changes, when the group copy made with the update would leave a device of the same limits
 * no room for the update that a change of the host needs (format 11.6, 13.3): on the host, when the
 * update would be the last or beyond the last of those the device keeps after the group state it
 * holds in full (kept_owner_key_updates); on a device that took a group copy and has made no update
 * on it yet, when it would be one more than the device keeps. The group owner first approves a
 * group state of the current epoch. CPB_STATUS_WRONG_STATE on a device that created the group,
 * before its first group state, and while something the group owner approved is not yet taken. Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param recovery_key The public recovery key of the current epoch, Nko bytes: the update reveals
 *     it, and it becomes the confirming key of the next epoch.
 * @param recovery_key_length Its length.
 * @param new_recovery_key The public key of the new recovery key, Nko bytes.
 * @param new_recovery_key_length Its length.
 */
cpb_status cpb_core_update_owner_key(
    cpb_core *core,
    uint64_t now,
    const uint8_t *recovery_key,
    size_t recovery_key_length,
    const uint8_t *new_recovery_key,
    size_t new_recovery_key_length);

/**
 * Makes the group closure of the current epoch, to close the group or in advance (goal 10, format
 * 6.6). The core asks the recovery key for the signature and gives the finished message with
 * cpb_core_poll_transmit to CPB_DESTINATION_APPLICATION; it does not keep it and does not take it.
 * The group closes when the application gives the message to the host or to any group member, as a
 * message from the transport. A group member or a bootstrapped device makes it only after it took a
 * group copy (format 11.6), and gives CPB_STATUS_NOT_HOST otherwise. A recovery key that is not the
 * one the Group names gives CPB_STATUS_INVALID_ARGUMENT; CPB_STATUS_WRONG_STATE while something the
 * group owner approved is not yet taken. Not thread-safe: call it for one object from one thread at
 * a time.
 *
 * @param core The core.
 * @param recovery_key The public recovery key of the current epoch, Nko bytes: the group closure
 *     reveals it.
 * @param recovery_key_length Its length.
 */
cpb_status cpb_core_sign_group_closure(
    cpb_core *core,
    const uint8_t *recovery_key,
    size_t recovery_key_length);

#ifdef __cplusplus
}
#endif

#endif /* CPB_H */
