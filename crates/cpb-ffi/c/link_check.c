/*
 * SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 HunterEwok
 *
 * Links a C11 program against the static library and calls each function it exports, through
 * include/cpb.h alone. Exits with 0 when every answer is the one the header describes.
 *
 * Its one argument is the file of the records of a group of four devices
 * (crates/cpb-ffi/testdata/group-of-four.bin): the program gives them back to four cores, carries
 * the messages of each to the others and calls the functions of peers, transfers and the host on a
 * live group, each with an answer that fills its structures.
 */

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <malloc.h>
#endif

#include "cpb.h"

/* A value that names no status (api.md 9.1). */
#define NOT_A_STATUS ((cpb_status)0xF000u)

/*
 * The parts of the interface the library under test was built with: by default the default build
 * of the crate, which has both. A check of another build defines it on the command line.
 */
#ifndef EXPECTED_BUILD_FEATURES
#define EXPECTED_BUILD_FEATURES (CPB_BUILD_FEATURE_HOST | CPB_BUILD_FEATURE_KEY_IN_LIBRARY)
#endif

/*
 * Lengths of suite 0x0001 (format 4.3): an uncompressed P-256 point, r and s, SHA-256, and the
 * digits of a short code of SPAKE2+.
 */
#define SUITE_0X0001_DEVICE_PUBLIC_KEY 65u
#define SUITE_0X0001_DEVICE_SIGNATURE 64u
#define SUITE_0X0001_OWNER_PUBLIC_KEY 65u
#define SUITE_0X0001_OWNER_SIGNATURE 64u
#define SUITE_0X0001_HASH 32u
#define SUITE_0X0001_SHORT_CODE_DIGITS 8u
#define SUITE_0X0001_OWNER_KEY_SEED 32u

/* The limits of the cores of this check: short parts, so that a record comes in parts. */
#define CHECK_MESSAGE_PART 16u
#define CHECK_QUEUED_OUTPUTS 4u
#define CHECK_LOG_RECORDS 8u
#define CHECK_ADDRESSES_PER_PEER 1u

/* The monotonic time the session starts at, in milliseconds. */
#define CHECK_START_TIME 1000u

/* A random byte, the same each time: the check looks at the interface, not at the randomness. */
#define CHECK_ENTROPY_BYTE 0x5Au

/* A byte of a public key held outside the core: the core checks only its length. */
#define CHECK_EXTERNAL_KEY_BYTE 0x04u

/* A store_id that names no record. */
#define CHECK_NO_SUCH_STORE 0xFFFFu

/* The size of the buffers for a key and for a description. */
#define CHECK_KEY_CAPACITY 2048u
#define CHECK_TEXT_CAPACITY 1024u

/* The most parts the check polls in one go before it calls the records endless. */
#define CHECK_MOST_PARTS 256u

/* A session lifetime of the check, in seconds. */
#define CHECK_SESSION_LIFETIME 60u

/* A request number the core never gave. */
#define CHECK_NO_SUCH_REQUEST 0xFFFFu

/* Bytes of the message the check gives a device outside any group. */
#define CHECK_MESSAGE_LENGTH 4u

/* A value of no diagnostics mode. */
#define CHECK_NO_DIAGNOSTICS_MODE 3u

/* The most records of one kind and index the check keeps, and the most bytes of each. */
#define CHECK_MOST_RECORDS 8u
#define CHECK_RECORD_CAPACITY 1024u

/* The bytes the check gives a record back in. */
#define CHECK_LOAD_PART 7u

/*
 * The devices of the group of the file, by their line: the host, two members whose keys the
 * library holds, and a member whose key is held outside.
 */
#define GROUP_DEVICES 4u
#define GROUP_HOST 0u
#define GROUP_FIRST_MEMBER 1u
#define GROUP_SECOND_MEMBER 2u
#define GROUP_EXTERNAL_MEMBER 3u

/* The most bytes of the file of the group. */
#define GROUP_FILE_CAPACITY 16384u

/*
 * What an entry of the file is, and where its fields are: the device (1 byte), what the entry is
 * (1 byte), the record kind (2 bytes), the record index (4 bytes) and the length of the bytes
 * (4 bytes), in network byte order, then the bytes.
 */
#define ENTRY_RECORD 1u
#define ENTRY_EXTERNAL_KEY 2u
#define ENTRY_DEVICE 0u
#define ENTRY_WHAT 1u
#define ENTRY_KIND 2u
#define ENTRY_KIND_LENGTH 2u
#define ENTRY_INDEX 4u
#define ENTRY_LENGTH 8u
#define ENTRY_NUMBER_LENGTH 4u
#define ENTRY_HEADER_LENGTH 12u

/*
 * The limits of the cores of the group: room for the whole group, its transfers and its records
 * in parts.
 */
#define GROUP_SIZE 4u
/* The owner key updates each core keeps: the fewest of a host. */
#define GROUP_KEPT_OWNER_KEY_UPDATES 2u
#define GROUP_TRANSFERS 2u
#define GROUP_WINDOW 4u
#define GROUP_MESSAGE_PART 64u
#define GROUP_QUEUED_OUTPUTS 8u
#define GROUP_ADDRESSES_PER_PEER 2u

/* The transport address of each device is one byte, its line. */
#define GROUP_ADDRESS_LENGTH 1u

/* The time of every call after the sessions start, in milliseconds. */
#define GROUP_LATER_TIME 2000u

/* The most rounds of carrying messages before the group is taken as settled. */
#define GROUP_MOST_ROUNDS 16u

/*
 * The transfer of the check: its application protocol, its length, its first packet, and the
 * receive limit of its receiver in packets.
 */
#define GROUP_PROTOCOL 9u
#define GROUP_TRANSFER_LENGTH 128u
#define GROUP_FIRST_PACKET 1u
#define GROUP_RECEIVE_LIMIT 3u

/* The boot count of the first session of a device. */
#define GROUP_FIRST_BOOT_COUNT 1u

/*
 * The peers of the first member: the host and the second member, whose announcements are signed;
 * and the addresses each of them sent from.
 */
#define GROUP_PEERS_OF_THE_FIRST 2u

/* The application data hash of the group: its first byte, and each next byte one more. */
#define GROUP_DATA_HASH_FIRST_BYTE 0xD0u
#define GROUP_ADDRESSES_SEEN 1u

/* The random byte of each device of the group. */
static const uint8_t group_entropy_bytes[GROUP_DEVICES] = {0x11u, 0x22u, 0x33u, 0x44u};

/* The payload of the one data packet of the transfer. */
static const char group_payload[] = "payload of a transfer";

/* A pointer to any function; void (*)(void) converts to and from every function pointer type. */
typedef void (*generic_function)(void);

/* Every function of the header: the program links only against a library that defines each. */
static const generic_function every_function[] = {
    (generic_function)&cpb_api_version,
    (generic_function)&cpb_build_features,
    (generic_function)&cpb_get_suite_lengths,
    (generic_function)&cpb_status_class,
    (generic_function)&cpb_status_text,
    (generic_function)&cpb_describe_log_record,
    (generic_function)&cpb_make_owner_key_pair,
    (generic_function)&cpb_make_owner_key_pair_from_seed,
    (generic_function)&cpb_sign_with_owner_key,
    (generic_function)&cpb_core_memory_size,
    (generic_function)&cpb_core_init,
    (generic_function)&cpb_core_wipe,
    (generic_function)&cpb_core_set_diagnostics_mode,
    (generic_function)&cpb_core_add_entropy,
    (generic_function)&cpb_core_load_record,
    (generic_function)&cpb_core_generate_device_key,
    (generic_function)&cpb_core_set_external_device_key,
    (generic_function)&cpb_core_get_device_key,
    (generic_function)&cpb_core_start_session,
    (generic_function)&cpb_core_set_session_lifetime,
    (generic_function)&cpb_core_receive,
    (generic_function)&cpb_core_handle_timeout,
    (generic_function)&cpb_core_poll_deadline,
    (generic_function)&cpb_core_poll_transmit,
    (generic_function)&cpb_core_poll_store,
    (generic_function)&cpb_core_confirm_store,
    (generic_function)&cpb_core_poll_event,
    (generic_function)&cpb_core_poll_log,
    (generic_function)&cpb_core_last_error,
    (generic_function)&cpb_core_poll_signature_request,
    (generic_function)&cpb_core_supply_signature,
    (generic_function)&cpb_core_cancel_signature_request,
    (generic_function)&cpb_core_get_state,
    (generic_function)&cpb_core_get_peer,
    (generic_function)&cpb_core_get_peer_address,
    (generic_function)&cpb_core_open_transfer,
    (generic_function)&cpb_core_send_data,
    (generic_function)&cpb_core_cancel_transfer,
    (generic_function)&cpb_core_set_receive_limit,
    (generic_function)&cpb_core_forget_transfers,
    (generic_function)&cpb_core_forget_packets,
    (generic_function)&cpb_core_suspend_member,
    (generic_function)&cpb_core_cancel_suspension,
    (generic_function)&cpb_core_certify_group_state,
    (generic_function)&cpb_core_issue_bootstrapping_code,
    (generic_function)&cpb_core_accept_bootstrapping_code,
    (generic_function)&cpb_core_issue_device_bootstrapping_code,
    (generic_function)&cpb_core_start_bootstrapping,
    (generic_function)&cpb_core_issue_short_code,
    (generic_function)&cpb_core_open_short_code_window,
    (generic_function)&cpb_core_close_short_code_window,
    (generic_function)&cpb_core_enter_short_code,
    (generic_function)&cpb_core_revoke_bootstrapping_code,
    (generic_function)&cpb_core_set_code_note,
    (generic_function)&cpb_core_create_group,
    (generic_function)&cpb_core_take_group_copy,
    (generic_function)&cpb_core_get_admission_request,
    (generic_function)&cpb_core_drop_admission_request,
    (generic_function)&cpb_core_draft_begin,
    (generic_function)&cpb_core_draft_add_member,
    (generic_function)&cpb_core_draft_remove_member,
    (generic_function)&cpb_core_get_group_state,
    (generic_function)&cpb_core_get_group_state_line,
    (generic_function)&cpb_core_draft_find_member,
    (generic_function)&cpb_core_draft_set_permissions,
    (generic_function)&cpb_core_draft_set_session_lifetime,
    (generic_function)&cpb_core_draft_set_group_name,
    (generic_function)&cpb_core_draft_set_application_data_hash,
    (generic_function)&cpb_core_approve_draft,
    (generic_function)&cpb_core_update_owner_key,
    (generic_function)&cpb_core_sign_group_closure,
};

static int failures = 0;

static void expect(int condition, const char *what)
{
    if (!condition) {
        fprintf(stderr, "link_check: %s\n", what);
        failures++;
    }
}

/* How many functions of a part the check called, and how many of them answered NOT_BUILT. */
typedef struct part_answers {
    unsigned functions;
    unsigned not_built;
} part_answers;

static void count_answer(part_answers *answers, cpb_status status)
{
    answers->functions++;
    if (status == CPB_STATUS_NOT_BUILT) {
        answers->not_built++;
    }
}

/* Every function of the host, called with no core: one that is built refuses the argument. */
static part_answers host_answers(void)
{
    part_answers answers = {0u, 0u};
    count_answer(&answers, cpb_core_suspend_member(NULL, 0, NULL));
    count_answer(&answers, cpb_core_cancel_suspension(NULL, 0, NULL));
    count_answer(&answers, cpb_core_certify_group_state(NULL, 0));
    count_answer(&answers, cpb_core_issue_bootstrapping_code(NULL, 0, 0, NULL, NULL, 0, NULL, NULL));
    count_answer(&answers, cpb_core_accept_bootstrapping_code(NULL, 0, 0, NULL, 0, NULL));
    count_answer(&answers, cpb_core_enter_short_code(NULL, 0, 0, NULL, 0, NULL));
    count_answer(&answers, cpb_core_revoke_bootstrapping_code(NULL, 0, 0));
    count_answer(&answers, cpb_core_set_code_note(NULL, 0, NULL, 0));
    count_answer(&answers, cpb_core_create_group(NULL, (cpb_cipher_suite)0, NULL, 0, NULL, 0));
    count_answer(&answers, cpb_core_take_group_copy(NULL, 0, 0, 0, NULL, 0, NULL, 0));
    count_answer(&answers, cpb_core_get_admission_request(NULL, 0, NULL));
    count_answer(&answers, cpb_core_drop_admission_request(NULL, NULL, 0));
    count_answer(&answers, cpb_core_draft_begin(NULL));
    count_answer(&answers, cpb_core_draft_add_member(NULL, NULL, 0, NULL, 0, NULL));
    count_answer(&answers, cpb_core_draft_remove_member(NULL, NULL));
    count_answer(&answers, cpb_core_get_group_state(NULL, CPB_GROUP_STATE_SOURCE_HOSTED, NULL));
    count_answer(&answers, cpb_core_get_group_state_line(NULL, CPB_GROUP_STATE_SOURCE_HOSTED, 0, NULL));
    count_answer(&answers, cpb_core_draft_find_member(NULL, NULL, NULL));
    count_answer(&answers, cpb_core_draft_set_permissions(NULL, 0, 0, 0, false));
    count_answer(&answers, cpb_core_draft_set_session_lifetime(NULL, 0));
    count_answer(&answers, cpb_core_draft_set_group_name(NULL, NULL, 0));
    count_answer(&answers, cpb_core_draft_set_application_data_hash(NULL, NULL, 0));
    count_answer(&answers, cpb_core_approve_draft(NULL, 0, NULL, 0));
    count_answer(&answers, cpb_core_update_owner_key(NULL, 0, NULL, 0, NULL, 0));
    count_answer(&answers, cpb_core_sign_group_closure(NULL, NULL, 0));
    return answers;
}

/* Every function of keys the library holds, called with no core and no place to write. */
static part_answers key_in_library_answers(void)
{
    part_answers answers = {0u, 0u};
    count_answer(&answers, cpb_core_generate_device_key(NULL, CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256));
    count_answer(&answers, cpb_make_owner_key_pair(CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256, NULL, 0,
                                                   NULL, 0, NULL, NULL, 0, NULL));
    count_answer(&answers, cpb_make_owner_key_pair_from_seed(CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256, NULL, 0,
                                                             NULL, 0, NULL, NULL, 0, NULL));
    count_answer(&answers, cpb_sign_with_owner_key(CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256, NULL, 0,
                                                   NULL, 0, NULL, 0, NULL, 0, NULL));
    return answers;
}

/* Whether the functions of a part answer as the build says: all of them, or none with NOT_BUILT. */
static int part_answers_as_built(part_answers answers, uint32_t bit)
{
    unsigned not_built = ((uint32_t)(EXPECTED_BUILD_FEATURES) & bit) != 0u ? 0u : answers.functions;
    return answers.not_built == not_built;
}

/* The configuration of the cores of this check, with one suite and the key where it says. */
static cpb_core_config check_config(const cpb_cipher_suite *suite, cpb_key_location location)
{
    cpb_core_config config;
    memset(&config, 0, sizeof config);
    config.struct_size = (uint32_t)sizeof config;
    config.cipher_suites = suite;
    config.cipher_suite_count = 1u;
    config.limits.max_message_part = CHECK_MESSAGE_PART;
    config.limits.max_queued_outputs = CHECK_QUEUED_OUTPUTS;
    config.limits.max_log_records = CHECK_LOG_RECORDS;
    config.limits.max_addresses_per_peer = CHECK_ADDRESSES_PER_PEER;
    config.device_key_location = location;
    return config;
}

/* A record the check polled whole: its kind, its index and its bytes. */
typedef struct kept_record {
    cpb_record_kind kind;
    uint32_t index;
    size_t length;
    uint8_t bytes[CHECK_RECORD_CAPACITY];
} kept_record;

/* The latest record of each kind and index a core wrote. */
typedef struct kept_records {
    unsigned count;
    kept_record records[CHECK_MOST_RECORDS];
} kept_records;

/* The place of the record of that kind and index among those kept, a new one if none, or NULL. */
static kept_record *kept_place(kept_records *kept, cpb_record_kind kind, uint32_t index)
{
    for (unsigned position = 0u; position < kept->count; position++) {
        if (kept->records[position].kind == kind && kept->records[position].index == index) {
            return &kept->records[position];
        }
    }
    if (kept->count == CHECK_MOST_RECORDS) {
        return NULL;
    }
    kept->records[kept->count].kind = kind;
    kept->records[kept->count].index = index;
    kept->records[kept->count].length = 0u;
    return &kept->records[kept->count++];
}

/*
 * Polls every part of every waiting record, checks that the parts come in order and confirms each
 * record once it is whole; keeps the bytes of each in kept, unless it is NULL. Returns the number
 * of records, and the kind of the last one.
 */
static unsigned store_records(
    cpb_core *core,
    uint32_t part_limit,
    kept_records *kept,
    cpb_record_kind *last_kind,
    bool *last_secret)
{
    unsigned records = 0u;
    unsigned parts = 0u;
    uint64_t expected_offset = 0u;
    cpb_store store;

    for (;;) {
        cpb_status status;
        memset(&store, 0, sizeof store);
        store.struct_size = (uint32_t)sizeof store;
        status = cpb_core_poll_store(core, &store);
        if (status == CPB_STATUS_EMPTY) {
            expect(expected_offset == 0u, "no record stops before its end");
            return records;
        }
        expect(status == CPB_STATUS_OK, "cpb_core_poll_store gives a part or CPB_STATUS_EMPTY");
        if (status != CPB_STATUS_OK || ++parts > CHECK_MOST_PARTS) {
            expect(0, "the records end");
            return records;
        }
        expect(store.operation == CPB_STORE_WRITE, "the core writes its records");
        expect(store.offset == expected_offset, "the parts of a record come in order");
        expect(store.part.length <= part_limit, "no part is longer than max_message_part");
        expect(store.part.length == 0u || store.part.bytes != NULL, "a part with bytes points to them");
        if (kept != NULL) {
            kept_record *place = kept_place(kept, store.record_kind, store.record_index);
            expect(place != NULL && store.record_length <= CHECK_RECORD_CAPACITY, "the check keeps the record");
            if (place != NULL && store.record_length <= CHECK_RECORD_CAPACITY &&
                store.offset + store.part.length <= store.record_length && store.part.length > 0u) {
                memcpy(place->bytes + store.offset, store.part.bytes, store.part.length);
                place->length = (size_t)store.record_length;
            }
        }
        expected_offset += store.part.length;
        if (expected_offset == store.record_length) {
            expect(cpb_core_confirm_store(core, store.store_id, CPB_STATUS_OK, 0) == CPB_STATUS_OK,
                   "cpb_core_confirm_store takes a record polled whole");
            *last_kind = store.record_kind;
            *last_secret = store.secret;
            expected_offset = 0u;
            records++;
        }
    }
}

/* Polls and confirms every waiting record of a core of the check outside any group. */
static unsigned store_all(cpb_core *core, cpb_record_kind *last_kind, bool *last_secret)
{
    return store_records(core, CHECK_MESSAGE_PART, NULL, last_kind, last_secret);
}

/* Gives the core CPB_MIN_ENTROPY_LENGTH random bytes, each of them byte. */
static void add_entropy_of(cpb_core *core, uint8_t byte)
{
    uint8_t entropy[CPB_MIN_ENTROPY_LENGTH];
    memset(entropy, byte, sizeof entropy);
    expect(cpb_core_add_entropy(core, entropy, sizeof entropy) == CPB_STATUS_OK, "cpb_core_add_entropy takes bytes");
}

/* Gives the core CPB_MIN_ENTROPY_LENGTH random bytes. */
static void add_entropy(cpb_core *core)
{
    uint8_t entropy[CPB_MIN_ENTROPY_LENGTH];
    memset(entropy, CHECK_ENTROPY_BYTE, sizeof entropy);
    expect(cpb_core_add_entropy(core, entropy, sizeof entropy) == CPB_STATUS_OK, "cpb_core_add_entropy takes bytes");
}

/* Memory of at least size bytes, aligned to CPB_MEMORY_ALIGNMENT, or NULL.
   The C library of Windows has no aligned_alloc; there its own pair of functions is used. */
static void *aligned_memory(size_t size)
{
    size_t rounded = (size + CPB_MEMORY_ALIGNMENT - 1u) / CPB_MEMORY_ALIGNMENT * CPB_MEMORY_ALIGNMENT;
#ifdef _WIN32
    return _aligned_malloc(rounded, CPB_MEMORY_ALIGNMENT);
#else
    return aligned_alloc(CPB_MEMORY_ALIGNMENT, rounded);
#endif
}

/* Frees memory that aligned_memory gave; NULL is allowed. */
static void free_aligned_memory(void *memory)
{
#ifdef _WIN32
    _aligned_free(memory);
#else
    free(memory);
#endif
}

/*
 * The diagnostics mode a core holds is the one each later log record names; a value of no mode is
 * refused. Then every waiting log record comes out of cpb_core_poll_log, whole.
 */
static void check_diagnostics_and_log(cpb_core *core)
{
    cpb_log_record record;
    unsigned polled = 0u;

    expect(cpb_core_set_diagnostics_mode(core, CPB_DIAGNOSTICS_RELEASE) == CPB_STATUS_OK,
           "cpb_core_set_diagnostics_mode takes release");
    expect(cpb_core_confirm_store(core, CHECK_NO_SUCH_STORE, CPB_STATUS_OK, 0) == CPB_STATUS_INVALID_ARGUMENT,
           "cpb_core_confirm_store refuses a store that names no record");
    memset(&record, 0, sizeof record);
    record.struct_size = (uint32_t)sizeof record;
    expect(cpb_core_last_error(core, &record) == CPB_STATUS_OK && record.diagnostics == CPB_DIAGNOSTICS_RELEASE,
           "a log record names the diagnostics mode set");
    expect(cpb_core_set_diagnostics_mode(core, (cpb_diagnostics_mode)CHECK_NO_DIAGNOSTICS_MODE) ==
               CPB_STATUS_INVALID_ARGUMENT,
           "cpb_core_set_diagnostics_mode refuses a value of no mode");
    expect(cpb_core_set_diagnostics_mode(core, CPB_DIAGNOSTICS_DEBUG) == CPB_STATUS_OK,
           "cpb_core_set_diagnostics_mode takes debug");
    expect(cpb_core_confirm_store(core, CHECK_NO_SUCH_STORE, CPB_STATUS_OK, 0) == CPB_STATUS_INVALID_ARGUMENT,
           "cpb_core_confirm_store refuses a store that names no record");
    memset(&record, 0, sizeof record);
    record.struct_size = (uint32_t)sizeof record;
    expect(cpb_core_last_error(core, &record) == CPB_STATUS_OK && record.diagnostics == CPB_DIAGNOSTICS_DEBUG,
           "a log record names the diagnostics mode set");

    for (;;) {
        cpb_status status;
        memset(&record, 0, sizeof record);
        record.struct_size = (uint32_t)sizeof record;
        status = cpb_core_poll_log(core, &record);
        if (status == CPB_STATUS_EMPTY) {
            break;
        }
        expect(status == CPB_STATUS_OK && record.struct_size == sizeof record && record.section != NULL &&
                   record.source_location != NULL,
               "cpb_core_poll_log gives a whole record");
        if (status != CPB_STATUS_OK || ++polled > CHECK_LOG_RECORDS) {
            expect(0, "the log records end");
            return;
        }
    }
    expect(polled > 0u, "the failed calls left log records to poll");
}

/*
 * One life of a core with its key outside: memory, init, random bytes, the public key, a session
 * and its records, the state, a failed call with its log record and description, and the wipe.
 */
static void check_life_with_external_key(void)
{
    static const cpb_cipher_suite suite = CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256;
    cpb_core_config config = check_config(&suite, CPB_KEY_EXTERNAL);
    cpb_suite_lengths lengths;
    cpb_core *core = NULL;
    cpb_core_state state;
    cpb_log_record record;
    cpb_event event;
    cpb_transmit transmit;
    cpb_signature_request request;
    cpb_peer_state peer;
    cpb_transport_address from;
    cpb_key_reference unknown;
    const uint8_t message[CHECK_MESSAGE_LENGTH] = {0u};
    uint64_t last_received = 0u;
    uint64_t deadline = 0u;
    cpb_record_kind kind = CPB_RECORD_DEVICE_KEY;
    bool secret = true;
    uint8_t key[CHECK_KEY_CAPACITY];
    uint8_t copied[CHECK_KEY_CAPACITY];
    char text[CHECK_TEXT_CAPACITY];
    size_t size = 0u;
    size_t length = 0u;
    size_t position;
    unsigned char *memory;
    int only_mark = 1;
    uint32_t mark;

    memset(&lengths, 0, sizeof lengths);
    lengths.struct_size = (uint32_t)sizeof lengths;
    expect(cpb_get_suite_lengths(suite, &lengths) == CPB_STATUS_OK, "suite 0x0001 has lengths");
    expect(lengths.struct_size == sizeof lengths && lengths.device_public_key == SUITE_0X0001_DEVICE_PUBLIC_KEY &&
               lengths.device_signature == SUITE_0X0001_DEVICE_SIGNATURE &&
               lengths.owner_public_key == SUITE_0X0001_OWNER_PUBLIC_KEY &&
               lengths.owner_signature == SUITE_0X0001_OWNER_SIGNATURE && lengths.hash == SUITE_0X0001_HASH &&
               lengths.short_code_digits == SUITE_0X0001_SHORT_CODE_DIGITS &&
               lengths.owner_key_seed == SUITE_0X0001_OWNER_KEY_SEED,
           "suite 0x0001 has every length of format 4.3");
    expect(cpb_core_memory_size(&config, &size) == CPB_STATUS_OK && size > 0u,
           "cpb_core_memory_size gives a size for a configuration");
    memory = aligned_memory(size);
    if (memory == NULL) {
        expect(0, "the check has memory for a core");
        return;
    }
    expect(cpb_core_init(&core, memory + 1, size, &config) == CPB_STATUS_MISALIGNED_MEMORY,
           "cpb_core_init refuses memory that is not aligned");
    expect(cpb_core_init(&core, memory, size - 1u, &config) == CPB_STATUS_MEMORY_TOO_SMALL,
           "cpb_core_init refuses memory that is too small");
    expect(cpb_core_init(&core, memory, size, &config) == CPB_STATUS_OK && core != NULL,
           "cpb_core_init makes a core");
    if (core == NULL) {
        free_aligned_memory(memory);
        return;
    }

    add_entropy(core);
    memset(key, CHECK_EXTERNAL_KEY_BYTE, sizeof key);
    expect(cpb_core_set_external_device_key(core, suite, key, lengths.device_public_key) == CPB_STATUS_OK,
           "cpb_core_set_external_device_key takes a key of Nkd bytes");
    expect(cpb_core_get_device_key(core, copied, 1u, &length) == CPB_STATUS_BUFFER_TOO_SMALL &&
               length == lengths.device_public_key,
           "cpb_core_get_device_key names the length a small buffer needs");
    expect(cpb_core_get_device_key(core, copied, sizeof copied, &length) == CPB_STATUS_OK &&
               length == lengths.device_public_key && memcmp(copied, key, length) == 0,
           "cpb_core_get_device_key copies the key");

    expect(cpb_core_start_session(core, CHECK_START_TIME) == CPB_STATUS_OK, "cpb_core_start_session starts");
    expect(store_all(core, &kind, &secret) == 2u, "a new device stores its key and its boot count");
    expect(kind == CPB_RECORD_BOOT_COUNT_AND_SEED && secret, "the boot count and the seed are a secret record");

    memset(&state, 0, sizeof state);
    state.struct_size = (uint32_t)sizeof state;
    expect(cpb_core_get_state(core, &state) == CPB_STATUS_OK, "cpb_core_get_state answers");
    expect(state.boot_count == 1u && state.device.length == lengths.hash && state.cipher_suite == 0 &&
               state.application_data_hash.length == 0u,
           "the state names the first session and the key reference of the device, and no group");

    memset(&event, 0, sizeof event);
    event.struct_size = (uint32_t)sizeof event;
    expect(cpb_core_poll_event(core, &event) == CPB_STATUS_EMPTY, "a session that goes on has no event yet");

    memset(&transmit, 0, sizeof transmit);
    transmit.struct_size = (uint32_t)sizeof transmit;
    expect(cpb_core_poll_transmit(core, &transmit) == CPB_STATUS_EMPTY, "a device outside any group sends nothing");
    memset(&request, 0, sizeof request);
    request.struct_size = (uint32_t)sizeof request;
    expect(cpb_core_poll_signature_request(core, &request) == CPB_STATUS_EMPTY,
           "a device outside any group asks for no signature");
    expect(cpb_core_poll_deadline(core, &deadline) == CPB_STATUS_EMPTY, "a session outside any group has no deadline");
    expect(cpb_core_set_session_lifetime(core, 0u) == CPB_STATUS_INVALID_ARGUMENT,
           "cpb_core_set_session_lifetime refuses no time");
    expect(cpb_core_set_session_lifetime(core, CHECK_SESSION_LIFETIME) == CPB_STATUS_OK,
           "cpb_core_set_session_lifetime takes a lifetime");
    expect(cpb_core_handle_timeout(core, CHECK_START_TIME) == CPB_STATUS_OK, "cpb_core_handle_timeout takes the time");
    expect(cpb_core_cancel_signature_request(core, CHECK_NO_SUCH_REQUEST) == CPB_STATUS_INVALID_ARGUMENT,
           "cpb_core_cancel_signature_request refuses a request never given");
    expect(cpb_core_supply_signature(core, CHECK_NO_SUCH_REQUEST, NULL, 0u) == CPB_STATUS_INVALID_ARGUMENT,
           "cpb_core_supply_signature refuses a request never given");

    memset(&from, 0, sizeof from);
    from.length = 1u;
    expect(cpb_core_receive(core, CHECK_START_TIME, NULL, sizeof message, 0u, message, sizeof message) ==
               CPB_STATUS_INVALID_ARGUMENT,
           "cpb_core_receive refuses a message from no address");
    expect(cpb_core_receive(core, CHECK_START_TIME, &from, sizeof message, 1u, message, sizeof message) ==
               CPB_STATUS_INVALID_ARGUMENT,
           "cpb_core_receive refuses a part past the length of its message");
    expect(cpb_core_receive(core, CHECK_START_TIME, &from, sizeof message, 0u, message, sizeof message) ==
               CPB_STATUS_DISCARDED,
           "a device outside any group discards a message of a group");
    memset(&record, 0, sizeof record);
    record.struct_size = (uint32_t)sizeof record;
    expect(cpb_core_last_error(core, &record) == CPB_STATUS_OK && record.status == CPB_STATUS_DISCARDED &&
               record.level == CPB_LOG_NOTICE,
           "a discarded message leaves a notice as the last error");
    memset(&peer, 0, sizeof peer);
    peer.struct_size = (uint32_t)sizeof peer;
    expect(state.peer_count == 0u && cpb_core_get_peer(core, 0u, &peer) == CPB_STATUS_INVALID_ARGUMENT,
           "a device outside any group holds no session of another device");
    memset(&unknown, 0, sizeof unknown);
    unknown.length = (uint8_t)lengths.hash;
    expect(cpb_core_get_peer_address(core, &unknown, 0u, &from, &last_received) == CPB_STATUS_INVALID_ARGUMENT,
           "cpb_core_get_peer_address refuses a device whose session the core does not hold");
    expect(cpb_core_get_peer_address(core, NULL, 0u, &from, &last_received) == CPB_STATUS_INVALID_ARGUMENT,
           "cpb_core_get_peer_address refuses no device");

    expect(cpb_core_confirm_store(core, CHECK_NO_SUCH_STORE, CPB_STATUS_OK, 0) == CPB_STATUS_INVALID_ARGUMENT,
           "cpb_core_confirm_store refuses a store that names no record");
    memset(&record, 0, sizeof record);
    record.struct_size = (uint32_t)sizeof record;
    expect(cpb_core_last_error(core, &record) == CPB_STATUS_OK && record.status == CPB_STATUS_INVALID_ARGUMENT &&
               record.level == CPB_LOG_ERROR && record.section != NULL && record.source_location != NULL,
           "cpb_core_last_error gives the record of the failed call");
    record.diagnostics = CPB_DIAGNOSTICS_DEBUG;
    expect(cpb_describe_log_record(&record, text, sizeof text, &length) == CPB_STATUS_OK &&
               length == strlen(text) && strstr(text, "CPB_STATUS_INVALID_ARGUMENT") != NULL,
           "cpb_describe_log_record names the status in debug mode");
    check_diagnostics_and_log(core);

    expect(cpb_core_wipe(core) == CPB_STATUS_OK, "cpb_core_wipe wipes");
    memcpy(&mark, memory, sizeof mark);
    for (position = sizeof mark; position < size; position++) {
        if (memory[position] != 0u) {
            only_mark = 0;
        }
    }
    expect(mark != 0u && only_mark, "the wipe leaves only the mark");
    expect(cpb_core_start_session(core, CHECK_START_TIME) == CPB_STATUS_WRONG_STATE,
           "every call after the wipe gives CPB_STATUS_WRONG_STATE");
    expect(cpb_core_get_device_key(core, copied, sizeof copied, &length) == CPB_STATUS_WRONG_STATE,
           "cpb_core_get_device_key after the wipe gives CPB_STATUS_WRONG_STATE");
    free_aligned_memory(memory);
}

/* A core of the check in memory of its own, or a NULL core when the check has no memory for it. */
typedef struct check_core {
    unsigned char *memory;
    cpb_core *core;
} check_core;

/* Makes a core with the given configuration. */
static check_core make_core(const cpb_core_config *config)
{
    check_core made = {NULL, NULL};
    size_t size = 0u;
    expect(cpb_core_memory_size(config, &size) == CPB_STATUS_OK, "cpb_core_memory_size gives a size");
    made.memory = aligned_memory(size);
    if (made.memory == NULL) {
        expect(0, "the check has memory for a core");
        return made;
    }
    expect(cpb_core_init(&made.core, made.memory, size, config) == CPB_STATUS_OK && made.core != NULL,
           "cpb_core_init makes a core");
    return made;
}

/* Wipes the core and frees its memory. */
static void end_core(check_core *made)
{
    if (made->core != NULL) {
        expect(cpb_core_wipe(made->core) == CPB_STATUS_OK, "cpb_core_wipe wipes");
    }
    free_aligned_memory(made->memory);
    made->memory = NULL;
    made->core = NULL;
}

/* Gives a kept record back to a core in parts of CHECK_LOAD_PART bytes. */
static cpb_status load_kept(cpb_core *core, const kept_record *record)
{
    size_t offset = 0u;
    do {
        size_t part = record->length - offset < CHECK_LOAD_PART ? record->length - offset : CHECK_LOAD_PART;
        cpb_status status = cpb_core_load_record(core, record->kind, record->index, record->length, offset,
                                                 part == 0u ? NULL : record->bytes + offset, part);
        if (status != CPB_STATUS_OK) {
            return status;
        }
        offset += part;
    } while (offset < record->length);
    return CPB_STATUS_OK;
}

/*
 * A device key made in the library waits for the seed to be stored; the records written are given
 * back to a second core, which starts its session with the same key.
 */
static void check_life_with_key_in_library(void)
{
    static const cpb_cipher_suite suite = CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256;
    cpb_core_config config = check_config(&suite, CPB_KEY_IN_LIBRARY);
    kept_records kept;
    check_core first;
    check_core second;
    cpb_record_kind kind = CPB_RECORD_BOOT_COUNT_AND_SEED;
    bool secret = false;
    uint8_t key[CHECK_KEY_CAPACITY];
    uint8_t loaded_key[CHECK_KEY_CAPACITY];
    size_t key_length = 0u;
    size_t loaded_length = 0u;
    cpb_status loaded = CPB_STATUS_OK;

    memset(&kept, 0, sizeof kept);
    first = make_core(&config);
    if (first.core == NULL) {
        end_core(&first);
        return;
    }
    expect(cpb_core_generate_device_key(first.core, suite) == CPB_STATUS_NEEDS_ENTROPY,
           "cpb_core_generate_device_key needs random bytes first");
    add_entropy(first.core);
    expect(cpb_core_generate_device_key(first.core, suite) == CPB_STATUS_SEED_NOT_STORED,
           "cpb_core_generate_device_key waits for the seed to be stored");
    expect(store_records(first.core, CHECK_MESSAGE_PART, &kept, &kind, &secret) == 1u &&
               kind == CPB_RECORD_BOOT_COUNT_AND_SEED && secret,
           "the seed is a secret record of its own");
    expect(cpb_core_generate_device_key(first.core, suite) == CPB_STATUS_OK,
           "cpb_core_generate_device_key makes a key");
    expect(store_records(first.core, CHECK_MESSAGE_PART, &kept, &kind, &secret) == 1u &&
               kind == CPB_RECORD_DEVICE_KEY && secret,
           "a key in the library is a secret record");
    expect(cpb_core_start_session(first.core, CHECK_START_TIME) == CPB_STATUS_OK, "cpb_core_start_session starts");
    store_records(first.core, CHECK_MESSAGE_PART, &kept, &kind, &secret);
    expect(cpb_core_get_device_key(first.core, key, sizeof key, &key_length) == CPB_STATUS_OK &&
               key_length == SUITE_0X0001_DEVICE_PUBLIC_KEY,
           "cpb_core_get_device_key gives the key made");

    second = make_core(&config);
    if (second.core != NULL) {
        add_entropy(second.core);
        for (unsigned position = 0u; position < kept.count && loaded == CPB_STATUS_OK; position++) {
            loaded = load_kept(second.core, &kept.records[position]);
        }
        expect(loaded == CPB_STATUS_OK && kept.count == 2u, "cpb_core_load_record takes the seed and the key back");
        expect(cpb_core_start_session(second.core, CHECK_START_TIME) == CPB_STATUS_OK,
               "a core given its records back starts its session");
        expect(cpb_core_get_device_key(second.core, loaded_key, sizeof loaded_key, &loaded_length) == CPB_STATUS_OK &&
                   loaded_length == key_length && memcmp(loaded_key, key, key_length) == 0,
               "the core given the records back holds the same key");
    }
    end_core(&second);
    end_core(&first);
}

/* One device of the group: its core, its transport address and its key reference. */
typedef struct group_device {
    check_core made;
    cpb_transport_address address;
    cpb_key_reference reference;
} group_device;

/* A number of count bytes in network byte order. */
static uint32_t network_number(const uint8_t *bytes, size_t count)
{
    uint32_t value = 0u;
    for (size_t position = 0u; position < count; position++) {
        value = (value << CHAR_BIT) | bytes[position];
    }
    return value;
}

/* The configuration of a device of the group, with its key where it says. */
static cpb_core_config group_config(const cpb_cipher_suite *suite, cpb_key_location location)
{
    cpb_core_config config = check_config(suite, location);
    config.limits.max_peers = GROUP_SIZE;
    config.limits.max_open_transfers = GROUP_TRANSFERS;
    config.limits.max_queued_packets = GROUP_TRANSFERS;
    config.limits.receive_window = GROUP_WINDOW;
    config.limits.max_hosted_members = GROUP_SIZE;
    config.limits.kept_owner_key_updates = GROUP_KEPT_OWNER_KEY_UPDATES;
    config.limits.max_message_part = GROUP_MESSAGE_PART;
    config.limits.max_queued_outputs = GROUP_QUEUED_OUTPUTS;
    config.limits.max_log_records = GROUP_QUEUED_OUTPUTS;
    config.limits.max_addresses_per_peer = GROUP_ADDRESSES_PER_PEER;
    return config;
}

/* Polls and confirms every record a core of the group has waiting. */
static void group_store(cpb_core *core)
{
    cpb_record_kind kind = CPB_RECORD_DEVICE_KEY;
    bool secret = false;
    store_records(core, GROUP_MESSAGE_PART, NULL, &kind, &secret);
}

/*
 * Gives core the record that a device writes in the startup in which it is named key, held outside: a core
 * that was named its key itself takes no records.
 */
static cpb_status load_external_key(
    cpb_core *core,
    const cpb_core_config *config,
    cpb_cipher_suite suite,
    const uint8_t *key,
    size_t length)
{
    kept_records kept;
    cpb_record_kind kind = CPB_RECORD_BOOT_COUNT_AND_SEED;
    bool secret = false;
    cpb_status given = CPB_STATUS_INTERNAL;
    check_core first = make_core(config);

    memset(&kept, 0, sizeof kept);
    if (first.core != NULL) {
        expect(cpb_core_set_external_device_key(first.core, suite, key, length) == CPB_STATUS_OK,
               "a core is named a key held outside");
        expect(store_records(first.core, GROUP_MESSAGE_PART, &kept, &kind, &secret) == 1u &&
                   kind == CPB_RECORD_DEVICE_KEY,
               "a key held outside is a record");
        given = load_kept(core, &kept.records[0]);
    }
    end_core(&first);
    return given;
}

/*
 * Makes the cores of the group and gives each its entries of the file, then starts their
 * sessions. Returns 0 when a core could not be made.
 */
static int make_group(group_device devices[GROUP_DEVICES], const uint8_t *file, size_t file_length)
{
    static const cpb_cipher_suite suite = CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256;
    for (unsigned device = 0u; device < GROUP_DEVICES; device++) {
        cpb_core_config config =
            group_config(&suite, device == GROUP_EXTERNAL_MEMBER ? CPB_KEY_EXTERNAL : CPB_KEY_IN_LIBRARY);
        cpb_core_state state;
        size_t at = 0u;
        devices[device].made = make_core(&config);
        if (devices[device].made.core == NULL) {
            return 0;
        }
        add_entropy_of(devices[device].made.core, group_entropy_bytes[device]);
        while (at + ENTRY_HEADER_LENGTH <= file_length) {
            const uint8_t *entry = file + at;
            uint32_t length = network_number(entry + ENTRY_LENGTH, ENTRY_NUMBER_LENGTH);
            const uint8_t *bytes = entry + ENTRY_HEADER_LENGTH;
            cpb_status given = CPB_STATUS_OK;
            if (length > file_length - at - ENTRY_HEADER_LENGTH) {
                expect(0, "every entry of the file of the group is whole");
                return 0;
            }
            at += ENTRY_HEADER_LENGTH + length;
            if (entry[ENTRY_DEVICE] != device) {
                continue;
            }
            if (entry[ENTRY_WHAT] == ENTRY_EXTERNAL_KEY) {
                given = load_external_key(devices[device].made.core, &config, suite, bytes, length);
            } else {
                expect(entry[ENTRY_WHAT] == ENTRY_RECORD, "an entry is a record or a key held outside");
                given = cpb_core_load_record(devices[device].made.core,
                                             (cpb_record_kind)network_number(entry + ENTRY_KIND, ENTRY_KIND_LENGTH),
                                             network_number(entry + ENTRY_INDEX, ENTRY_NUMBER_LENGTH), length, 0u,
                                             bytes, length);
            }
            expect(given == CPB_STATUS_OK, "a core takes each entry of the file of the group");
        }
        expect(at == file_length, "the file of the group ends with an entry");
        group_store(devices[device].made.core);
        expect(cpb_core_start_session(devices[device].made.core, CHECK_START_TIME) == CPB_STATUS_OK,
               "a device of the group starts its session");
        group_store(devices[device].made.core);
        memset(&devices[device].address, 0, sizeof devices[device].address);
        devices[device].address.length = GROUP_ADDRESS_LENGTH;
        devices[device].address.bytes[0] = (uint8_t)device;
        memset(&state, 0, sizeof state);
        state.struct_size = (uint32_t)sizeof state;
        expect(cpb_core_get_state(devices[device].made.core, &state) == CPB_STATUS_OK, "cpb_core_get_state answers");
        devices[device].reference = state.device;
    }
    return 1;
}

/* Whether two key references name the same device. */
static int same_device(const cpb_key_reference *first, const cpb_key_reference *second)
{
    return first->length == second->length && memcmp(first->bytes, second->bytes, first->length) == 0;
}

/* Whether a part sent to destination reaches the device. */
static int reaches(const cpb_destination *destination, const group_device *device)
{
    switch (destination->kind) {
    case CPB_DESTINATION_ALL_DEVICES:
        return 1;
    case CPB_DESTINATION_DEVICE:
        return same_device(&destination->device, &device->reference);
    case CPB_DESTINATION_REPLY:
        return destination->transport_address.length == device->address.length &&
               memcmp(destination->transport_address.bytes, device->address.bytes, device->address.length) == 0;
    default:
        expect(0, "a destination is all devices, one device or a reply");
        return 0;
    }
}

/*
 * Carries the messages of every device to the devices they are for until none sends more, and
 * confirms the records each writes. Returns the number of parts carried.
 */
static unsigned settle(group_device devices[GROUP_DEVICES], uint64_t now)
{
    unsigned carried = 0u;
    for (unsigned round = 0u; round < GROUP_MOST_ROUNDS; round++) {
        int moved = 0;
        /* A message that waits for a record is given once the record is confirmed. */
        for (unsigned device = 0u; device < GROUP_DEVICES; device++) {
            group_store(devices[device].made.core);
        }
        for (unsigned from = 0u; from < GROUP_DEVICES; from++) {
            for (;;) {
                cpb_transmit transmit;
                cpb_status status;
                memset(&transmit, 0, sizeof transmit);
                transmit.struct_size = (uint32_t)sizeof transmit;
                status = cpb_core_poll_transmit(devices[from].made.core, &transmit);
                if (status == CPB_STATUS_EMPTY) {
                    break;
                }
                expect(status == CPB_STATUS_OK && transmit.part.length <= GROUP_MESSAGE_PART,
                       "cpb_core_poll_transmit gives a part or CPB_STATUS_EMPTY");
                if (status != CPB_STATUS_OK) {
                    break;
                }
                moved = 1;
                carried++;
                for (unsigned to = 0u; to < GROUP_DEVICES; to++) {
                    if (to != from && reaches(&transmit.destination, &devices[to])) {
                        /* A message a device need not take is its own affair: the answer is not checked. */
                        (void)cpb_core_receive(devices[to].made.core, now, &devices[from].address,
                                               transmit.message_length, transmit.offset, transmit.part.bytes,
                                               transmit.part.length);
                    }
                }
            }
        }
        if (!moved) {
            return carried;
        }
    }
    expect(0, "the group settles");
    return carried;
}

/* What the events a core has waiting held, as the check looks at them. */
typedef struct seen_events {
    int ready;
    int suspension_changed;
    int transfer_opened;
    int packet_accepted;
} seen_events;

/*
 * Polls every event of a core; an event of a transfer to or from the expected peer, of the
 * expected number, is checked field by field as it comes, while its bytes are lent.
 */
static seen_events poll_events(cpb_core *core, const cpb_key_reference *peer, uint32_t transfer_number)
{
    seen_events seen = {0, 0, 0, 0};
    for (unsigned polled = 0u; polled <= GROUP_QUEUED_OUTPUTS; polled++) {
        cpb_event event;
        cpb_status status;
        memset(&event, 0, sizeof event);
        event.struct_size = (uint32_t)sizeof event;
        status = cpb_core_poll_event(core, &event);
        if (status == CPB_STATUS_EMPTY) {
            return seen;
        }
        expect(status == CPB_STATUS_OK && event.struct_size == sizeof event, "cpb_core_poll_event gives an event");
        if (event.kind == CPB_EVENT_READY) {
            seen.ready = 1;
        } else if (event.kind == CPB_EVENT_SUSPENSION_CHANGED) {
            seen.suspension_changed = 1;
        } else if (event.kind == CPB_EVENT_TRANSFER_OPENED) {
            const cpb_event_transfer_opened *opened = &event.detail.transfer_opened;
            seen.transfer_opened = 1;
            expect(peer != NULL && same_device(&opened->transfer.peer, peer) &&
                       opened->transfer.direction == CPB_TRANSFER_INCOMING &&
                       opened->transfer.transfer_number == transfer_number &&
                       opened->application_protocol == GROUP_PROTOCOL &&
                       opened->max_transfer_length == GROUP_TRANSFER_LENGTH &&
                       opened->receive_limit == GROUP_RECEIVE_LIMIT,
                   "CPB_EVENT_TRANSFER_OPENED names the transfer, its protocol, its length and its limit");
        } else if (event.kind == CPB_EVENT_PACKET_ACCEPTED) {
            const cpb_event_packet_accepted *accepted = &event.detail.packet_accepted;
            seen.packet_accepted = 1;
            expect(peer != NULL && same_device(&accepted->transfer.peer, peer) &&
                       accepted->transfer.transfer_number == transfer_number &&
                       accepted->packet_number == GROUP_FIRST_PACKET && accepted->end_of_transfer &&
                       accepted->payload.length == sizeof group_payload - 1u && accepted->payload.bytes != NULL &&
                       memcmp(accepted->payload.bytes, group_payload, accepted->payload.length) == 0,
                   "CPB_EVENT_PACKET_ACCEPTED names the packet and lends its payload");
        }
    }
    expect(0, "the events of a core end");
    return seen;
}

/* The state of a core of the group. */
static cpb_core_state group_state_of(cpb_core *core)
{
    cpb_core_state state;
    memset(&state, 0, sizeof state);
    state.struct_size = (uint32_t)sizeof state;
    expect(cpb_core_get_state(core, &state) == CPB_STATUS_OK, "cpb_core_get_state answers");
    return state;
}

/*
 * The member whose key is held outside asks for the signature of its announcement; the check
 * cancels it.
 */
static void check_group_signature_request(group_device devices[GROUP_DEVICES], const uint8_t *file, size_t length)
{
    cpb_signature_request request;
    cpb_core *external = devices[GROUP_EXTERNAL_MEMBER].made.core;
    const uint8_t *key = NULL;
    size_t key_length = 0u;
    for (size_t at = 0u; at + ENTRY_HEADER_LENGTH <= length;) {
        uint32_t entry_length = network_number(file + at + ENTRY_LENGTH, ENTRY_NUMBER_LENGTH);
        if (file[at + ENTRY_WHAT] == ENTRY_EXTERNAL_KEY) {
            key = file + at + ENTRY_HEADER_LENGTH;
            key_length = entry_length;
        }
        at += ENTRY_HEADER_LENGTH + entry_length;
    }
    memset(&request, 0, sizeof request);
    request.struct_size = (uint32_t)sizeof request;
    expect(cpb_core_poll_signature_request(external, &request) == CPB_STATUS_OK,
           "a device whose key is held outside asks for the signature of its announcement");
    expect(request.struct_size == sizeof request &&
               request.cipher_suite == CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256 &&
               request.signing_key == CPB_SIGNING_KEY_DEVICE &&
               request.message_kind == CPB_MESSAGE_SESSION_ANNOUNCEMENT && request.purpose != NULL &&
               request.purpose[0] != '\0',
           "the signature request names the suite, the device key, the message and its purpose");
    expect(key != NULL && request.public_key.length == key_length && request.public_key.bytes != NULL &&
               memcmp(request.public_key.bytes, key, key_length) == 0,
           "the signature request lends the public key held outside");
    expect(request.signed_content.length > 0u && request.signed_content.bytes != NULL,
           "the signature request lends the content to sign");
    expect(cpb_core_cancel_signature_request(external, request.request_id) == CPB_STATUS_OK,
           "cpb_core_cancel_signature_request cancels a request given");
}

/* The first member holds the sessions of the host and of the second member, with their addresses. */
static void check_group_peers(group_device devices[GROUP_DEVICES])
{
    cpb_core *first = devices[GROUP_FIRST_MEMBER].made.core;
    cpb_core_state state = group_state_of(first);
    unsigned named = 0u;
    uint64_t deadline = 0u;

    expect(state.ready && state.peer_count == GROUP_PEERS_OF_THE_FIRST, "the first member is ready with two peers");
    expect(state.application_data_hash.length == SUITE_0X0001_HASH, "the state has the application data hash");
    for (unsigned position = 0u; position < state.application_data_hash.length; position++) {
        expect(state.application_data_hash.bytes[position] == GROUP_DATA_HASH_FIRST_BYTE + position,
               "the application data hash is that of the group state");
    }
    expect(cpb_core_poll_deadline(first, &deadline) == CPB_STATUS_OK && deadline > CHECK_START_TIME,
           "a device in a group has a deadline");
    for (uint32_t position = 0u; position < state.peer_count; position++) {
        cpb_peer_state peer;
        cpb_transport_address address;
        uint64_t last_received = 0u;
        unsigned device = GROUP_DEVICES;
        memset(&peer, 0, sizeof peer);
        peer.struct_size = (uint32_t)sizeof peer;
        expect(cpb_core_get_peer(first, position, &peer) == CPB_STATUS_OK, "cpb_core_get_peer gives a peer");
        for (unsigned candidate = 0u; candidate < GROUP_DEVICES; candidate++) {
            if (same_device(&peer.device, &devices[candidate].reference)) {
                device = candidate;
            }
        }
        if (device == GROUP_DEVICES) {
            expect(0, "a peer is a device of the group");
            continue;
        }
        named |= 1u << device;
        expect(peer.struct_size == sizeof peer && peer.is_host == (device == GROUP_HOST) && peer.may_send_to &&
                   peer.may_receive_from && !peer.suspended && !peer.key_revoked && !peer.key_copied &&
                   peer.boot_count == GROUP_FIRST_BOOT_COUNT && peer.last_received == CHECK_START_TIME &&
                   peer.address_count == GROUP_ADDRESSES_SEEN && peer.display_name.bytes != NULL &&
                   peer.display_name.length > 0u,
               "cpb_core_get_peer fills every field of the peer");
        memset(&address, 0, sizeof address);
        expect(cpb_core_get_peer_address(first, &peer.device, 0u, &address, &last_received) == CPB_STATUS_OK &&
                   address.length == GROUP_ADDRESS_LENGTH && address.bytes[0] == device &&
                   last_received == CHECK_START_TIME,
               "cpb_core_get_peer_address gives the address the peer sent from");
    }
    expect(named == ((1u << GROUP_HOST) | (1u << GROUP_SECOND_MEMBER)), "the peers are the host and the second member");
}

/* A transfer of the first member to the second with one data packet, forgotten and cancelled. */
static void check_group_transfer(group_device devices[GROUP_DEVICES])
{
    cpb_core *first = devices[GROUP_FIRST_MEMBER].made.core;
    cpb_core *second = devices[GROUP_SECOND_MEMBER].made.core;
    const cpb_key_reference *to_second = &devices[GROUP_SECOND_MEMBER].reference;
    const cpb_key_reference *from_first = &devices[GROUP_FIRST_MEMBER].reference;
    uint32_t number = 0u;
    uint32_t next = 0u;
    seen_events seen;

    expect(cpb_core_set_receive_limit(second, GROUP_PROTOCOL, GROUP_RECEIVE_LIMIT) == CPB_STATUS_OK,
           "cpb_core_set_receive_limit takes a limit");
    expect(cpb_core_open_transfer(first, GROUP_LATER_TIME, to_second, GROUP_TRANSFER_LENGTH, GROUP_PROTOCOL,
                                  &number) == CPB_STATUS_OK &&
               number > 0u,
           "cpb_core_open_transfer opens a transfer and names its number");
    expect(cpb_core_send_data(first, GROUP_LATER_TIME, to_second, number, GROUP_FIRST_PACKET, true,
                              (const uint8_t *)group_payload, sizeof group_payload - 1u) == CPB_STATUS_OK,
           "cpb_core_send_data sends the last packet of the transfer");
    settle(devices, GROUP_LATER_TIME);
    seen = poll_events(second, from_first, number);
    expect(seen.transfer_opened && seen.packet_accepted, "the receiver has the transfer and its packet");
    expect(cpb_core_forget_packets(second, from_first, number, GROUP_FIRST_PACKET) == CPB_STATUS_OK,
           "cpb_core_forget_packets raises the threshold of the transfer");
    expect(cpb_core_forget_transfers(second, from_first, number) == CPB_STATUS_OK,
           "cpb_core_forget_transfers raises the threshold of the sender");
    expect(cpb_core_forget_packets(second, from_first, number, GROUP_FIRST_PACKET) == CPB_STATUS_UNKNOWN_TRANSFER,
           "a transfer forgotten is gone");
    expect(cpb_core_cancel_transfer(first, GROUP_LATER_TIME, to_second, number) == CPB_STATUS_UNKNOWN_TRANSFER,
           "the sender holds no transfer it sent whole");
    expect(cpb_core_open_transfer(first, GROUP_LATER_TIME, to_second, GROUP_TRANSFER_LENGTH, GROUP_PROTOCOL,
                                  &next) == CPB_STATUS_OK &&
               next == number + 1u,
           "the next transfer has the next number");
    expect(cpb_core_cancel_transfer(first, GROUP_LATER_TIME, to_second, next) == CPB_STATUS_OK,
           "cpb_core_cancel_transfer cancels an open transfer");
    expect(cpb_core_cancel_transfer(first, GROUP_LATER_TIME, to_second, next) == CPB_STATUS_UNKNOWN_TRANSFER,
           "a cancelled transfer is gone");
}

/* The host suspends the first member, lifts the suspension and certifies the group state again. */
static void check_group_host(group_device devices[GROUP_DEVICES])
{
    cpb_core *host = devices[GROUP_HOST].made.core;
    cpb_core *first = devices[GROUP_FIRST_MEMBER].made.core;
    const cpb_key_reference *member = &devices[GROUP_FIRST_MEMBER].reference;

    expect(cpb_core_suspend_member(host, GROUP_LATER_TIME, member) == CPB_STATUS_OK,
           "cpb_core_suspend_member suspends a member");
    settle(devices, GROUP_LATER_TIME);
    expect(poll_events(first, member, 0u).suspension_changed && group_state_of(first).suspended,
           "the member learns of its suspension");
    expect(cpb_core_cancel_suspension(host, GROUP_LATER_TIME, member) == CPB_STATUS_OK,
           "cpb_core_cancel_suspension lifts it");
    expect(cpb_core_certify_group_state(host, GROUP_LATER_TIME) == CPB_STATUS_OK,
           "cpb_core_certify_group_state certifies again");
    settle(devices, GROUP_LATER_TIME);
    expect(!group_state_of(first).suspended, "the member learns the suspension is lifted");
}

/* The group of four of the file, through every function of a live group. */
static void check_group(const char *path)
{
    static uint8_t file[GROUP_FILE_CAPACITY];
    group_device devices[GROUP_DEVICES];
    size_t length = 0u;
    FILE *stream = fopen(path, "rb");

    memset(devices, 0, sizeof devices);
    if (stream == NULL) {
        expect(0, "the file of the group opens");
        return;
    }
    length = fread(file, 1u, sizeof file, stream);
    expect(ferror(stream) == 0 && feof(stream) != 0, "the file of the group is read whole");
    fclose(stream);
    if (make_group(devices, file, length)) {
        check_group_signature_request(devices, file, length);
        expect(settle(devices, CHECK_START_TIME) > 0u, "the devices of the group send their announcements");
        expect(poll_events(devices[GROUP_FIRST_MEMBER].made.core, NULL, 0u).ready &&
                   poll_events(devices[GROUP_SECOND_MEMBER].made.core, NULL, 0u).ready,
               "the members are ready");
        check_group_peers(devices);
        check_group_transfer(devices);
        check_group_host(devices);
    }
    for (unsigned device = 0u; device < GROUP_DEVICES; device++) {
        end_core(&devices[device].made);
    }
}

int main(int argc, char **argv)
{
    cpb_suite_lengths lengths;
    const char *text = NULL;
    part_answers host = host_answers();
    part_answers key_in_library = key_in_library_answers();
    uint32_t named = 0;
    uint32_t expected = (uint32_t)(EXPECTED_BUILD_FEATURES);

    expect(cpb_api_version() == CPB_API_VERSION, "cpb_api_version is the version of the header");
    named = cpb_build_features();
    expect(named == expected, "cpb_build_features names exactly the parts the build has");
    expect(part_answers_as_built(host, CPB_BUILD_FEATURE_HOST),
           "the host functions answer CPB_STATUS_NOT_BUILT exactly in a build without the host");
    expect(part_answers_as_built(key_in_library, CPB_BUILD_FEATURE_KEY_IN_LIBRARY),
           "the functions of keys in the library answer CPB_STATUS_NOT_BUILT exactly in a build without them");

    memset(&lengths, 0, sizeof lengths);
    lengths.struct_size = (uint32_t)sizeof lengths;
    expect(cpb_get_suite_lengths(CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256, NULL) ==
               CPB_STATUS_INVALID_ARGUMENT,
           "cpb_get_suite_lengths refuses a null pointer");

    expect(cpb_status_class(CPB_STATUS_INTERNAL) == CPB_ERROR_CLASS_UNRECOVERABLE,
           "CPB_STATUS_INTERNAL is unrecoverable");
    expect(cpb_status_class(NOT_A_STATUS) == CPB_ERROR_CLASS_UNRECOVERABLE,
           "a value that is not a status is unrecoverable");
    text = cpb_status_text(CPB_STATUS_OK);
    expect(text != NULL && text[0] != '\0', "cpb_status_text has a text for CPB_STATUS_OK");
    text = cpb_status_text(NOT_A_STATUS);
    expect(text != NULL && text[0] != '\0', "cpb_status_text has a text for a value that is not a status");

    for (size_t index = 0; index < sizeof every_function / sizeof every_function[0]; index++) {
        expect(every_function[index] != NULL, "every function of the header is defined");
    }

    check_life_with_external_key();
    if ((named & CPB_BUILD_FEATURE_KEY_IN_LIBRARY) != 0u) {
        check_life_with_key_in_library();
    }
    /* The group needs the host functions and keys in the library. */
    if ((named & CPB_BUILD_FEATURE_HOST) != 0u && (named & CPB_BUILD_FEATURE_KEY_IN_LIBRARY) != 0u) {
        if (argc != 2) {
            expect(0, "the check is given the file of the group of four");
        } else {
            check_group(argv[1]);
        }
    }

    if (failures != 0) {
        return 1;
    }
    printf("link_check: every exported function answers as the header describes\n");
    return 0;
}
