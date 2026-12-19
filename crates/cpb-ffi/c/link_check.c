/*
 * SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 HunterEwok
 *
 * Links a C11 program against the static library and calls each function it exports, through
 * include/cpb.h alone. Exits with 0 when every answer is the one the header describes.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cpb.h"

/* A value that names no status (api.md 9.1). */
#define NOT_A_STATUS ((cpb_status)0xF000u)

/*
 * The parts of the interface the library under test was built with: by default the default build
 * of the crate, which has all three. A check of another build defines it on the command line.
 */
#ifndef EXPECTED_BUILD_FEATURES
#define EXPECTED_BUILD_FEATURES (CPB_BUILD_FEATURE_HOST | CPB_BUILD_FEATURE_TOOL | CPB_BUILD_FEATURE_KEY_IN_LIBRARY)
#endif

/* Lengths of suite 0x0001 (format 4.3): an uncompressed P-256 point, r and s, SHA-256. */
#define SUITE_0X0001_DEVICE_PUBLIC_KEY 65u
#define SUITE_0X0001_DEVICE_SIGNATURE 64u
#define SUITE_0X0001_HASH 32u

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

/* The most parts the check polls before it calls a record endless. */
#define CHECK_MOST_PARTS 64u

/* A session lifetime of the check, in seconds. */
#define CHECK_SESSION_LIFETIME 60u

/* A request number the core never gave. */
#define CHECK_NO_SUCH_REQUEST 0xFFFFu

/* Bytes of the message the check gives a device outside any group. */
#define CHECK_MESSAGE_LENGTH 4u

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
    (generic_function)&cpb_core_memory_size,
    (generic_function)&cpb_core_init,
    (generic_function)&cpb_core_wipe,
    (generic_function)&cpb_core_set_diagnostics_mode,
    (generic_function)&cpb_core_add_entropy,
    (generic_function)&cpb_core_load_record,
    (generic_function)&cpb_core_generate_device_key,
    (generic_function)&cpb_core_set_external_device_key,
    (generic_function)&cpb_core_get_device_key,
    (generic_function)&cpb_core_bind_group,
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
    (generic_function)&cpb_tool_memory_size,
    (generic_function)&cpb_tool_init,
    (generic_function)&cpb_tool_wipe,
    (generic_function)&cpb_tool_set_diagnostics_mode,
    (generic_function)&cpb_tool_add_entropy,
    (generic_function)&cpb_tool_load_record,
    (generic_function)&cpb_tool_set_external_owner_keys,
    (generic_function)&cpb_tool_set_external_next_owner_key,
    (generic_function)&cpb_tool_poll_signature_request,
    (generic_function)&cpb_tool_supply_signature,
    (generic_function)&cpb_tool_cancel_signature_request,
    (generic_function)&cpb_tool_poll_key_erasure,
    (generic_function)&cpb_tool_confirm_key_erasure,
    (generic_function)&cpb_tool_create_group,
    (generic_function)&cpb_tool_get_group,
    (generic_function)&cpb_tool_draft_begin,
    (generic_function)&cpb_tool_draft_add_member,
    (generic_function)&cpb_tool_draft_remove_member,
    (generic_function)&cpb_tool_draft_find_member,
    (generic_function)&cpb_tool_draft_set_permissions,
    (generic_function)&cpb_tool_draft_set_host,
    (generic_function)&cpb_tool_draft_set_session_lifetime,
    (generic_function)&cpb_tool_draft_set_group_name,
    (generic_function)&cpb_tool_approve_draft,
    (generic_function)&cpb_tool_update_owner_key,
    (generic_function)&cpb_tool_close_group,
    (generic_function)&cpb_tool_release_alternate_group_state,
    (generic_function)&cpb_tool_give_owner_key_update,
    (generic_function)&cpb_tool_request_admission_requests,
    (generic_function)&cpb_tool_receive,
    (generic_function)&cpb_tool_poll_transmit,
    (generic_function)&cpb_tool_poll_store,
    (generic_function)&cpb_tool_confirm_store,
    (generic_function)&cpb_tool_poll_event,
    (generic_function)&cpb_tool_poll_log,
    (generic_function)&cpb_tool_last_error,
};

static int failures = 0;

static void expect(int condition, const char *what)
{
    if (!condition) {
        fprintf(stderr, "link_check: %s\n", what);
        failures++;
    }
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

/*
 * Polls every part of every waiting record, checks that the parts come in order and confirms each
 * record once it is whole. Returns the number of records, and the kind of the last one.
 */
static unsigned store_all(cpb_core *core, cpb_record_kind *last_kind, bool *last_secret)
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
        expect(store.part.length <= CHECK_MESSAGE_PART, "no part is longer than max_message_part");
        expect(store.part.length == 0u || store.part.bytes != NULL, "a part with bytes points to them");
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

/* Gives the core CPB_MIN_ENTROPY_LENGTH random bytes. */
static void add_entropy(cpb_core *core)
{
    uint8_t entropy[CPB_MIN_ENTROPY_LENGTH];
    memset(entropy, CHECK_ENTROPY_BYTE, sizeof entropy);
    expect(cpb_core_add_entropy(core, entropy, sizeof entropy) == CPB_STATUS_OK, "cpb_core_add_entropy takes bytes");
}

/* Memory of at least size bytes, aligned to CPB_MEMORY_ALIGNMENT, or NULL. */
static void *aligned_memory(size_t size)
{
    size_t rounded = (size + CPB_MEMORY_ALIGNMENT - 1u) / CPB_MEMORY_ALIGNMENT * CPB_MEMORY_ALIGNMENT;
    return aligned_alloc(CPB_MEMORY_ALIGNMENT, rounded);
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
        free(memory);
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
    expect(state.boot_count == 1u && state.device.length == lengths.hash && state.cipher_suite == 0,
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
    free(memory);
}

int main(void)
{
    cpb_suite_lengths lengths;
    const char *text = NULL;
    uint32_t written = 0;
    uint32_t named = 0;

    expect(cpb_api_version() == CPB_API_VERSION, "cpb_api_version is the version of the header");
    /*
     * A part is named only once every function of it is written; while it is being written some of
     * them answer NOT_BUILT and the part is not named yet. A part left out of the build is never
     * named, and all its functions answer NOT_BUILT.
     */
    written = CPB_BUILD_FEATURE_KEY_IN_LIBRARY;
    if (cpb_core_suspend_member(NULL, 0, NULL) != CPB_STATUS_NOT_BUILT &&
        cpb_core_cancel_suspension(NULL, 0, NULL) != CPB_STATUS_NOT_BUILT &&
        cpb_core_certify_group_state(NULL, 0) != CPB_STATUS_NOT_BUILT) {
        written |= CPB_BUILD_FEATURE_HOST;
    }
    if (cpb_tool_wipe(NULL) != CPB_STATUS_NOT_BUILT) {
        written |= CPB_BUILD_FEATURE_TOOL;
    }
    named = cpb_build_features();
    expect((named & ~(uint32_t)(EXPECTED_BUILD_FEATURES)) == 0u,
           "cpb_build_features names no part this build leaves out");
    expect((named & ~written) == 0u, "cpb_build_features names a part only once all its functions are written");
    expect((named & CPB_BUILD_FEATURE_KEY_IN_LIBRARY) ==
               ((uint32_t)(EXPECTED_BUILD_FEATURES) & CPB_BUILD_FEATURE_KEY_IN_LIBRARY),
           "cpb_build_features names keys in the library exactly when the build has them");
    if (((uint32_t)(EXPECTED_BUILD_FEATURES) & CPB_BUILD_FEATURE_HOST) == 0u) {
        expect(cpb_core_suspend_member(NULL, 0, NULL) == CPB_STATUS_NOT_BUILT &&
                   cpb_core_cancel_suspension(NULL, 0, NULL) == CPB_STATUS_NOT_BUILT &&
                   cpb_core_certify_group_state(NULL, 0) == CPB_STATUS_NOT_BUILT,
               "every host function of a build without the host answers CPB_STATUS_NOT_BUILT");
    }

    memset(&lengths, 0, sizeof lengths);
    lengths.struct_size = (uint32_t)sizeof lengths;
    expect(cpb_get_suite_lengths(CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256, &lengths) == CPB_STATUS_OK,
           "cpb_get_suite_lengths answers for suite 0x0001");
    expect(lengths.device_public_key == SUITE_0X0001_DEVICE_PUBLIC_KEY &&
               lengths.device_signature == SUITE_0X0001_DEVICE_SIGNATURE && lengths.hash == SUITE_0X0001_HASH,
           "suite 0x0001 has the lengths of format 4.3");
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
    expect(cpb_tool_wipe(NULL) == CPB_STATUS_NOT_BUILT,
           "a function this version does not carry returns CPB_STATUS_NOT_BUILT");

    check_life_with_external_key();

    if (failures != 0) {
        return 1;
    }
    printf("link_check: every exported function answers as the header describes\n");
    return 0;
}
