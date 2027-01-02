/*
 * SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 HunterEwok
 *
 * Links a C11 program against the static library of the application protocols, which holds the
 * core too, through include/cpb.h and include/cpb_application_protocols.h alone. Exits with 0 when
 * every answer is the one the headers describe.
 *
 * Its one argument is the file of the records of a group of four devices
 * (crates/cpb-ffi/testdata/group-of-four.bin). The program gives them back to the cores of the
 * host and of two members, and lets one member ask the other, and the host, through each
 * application protocol.
 */

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <malloc.h>
#endif

#include "cpb.h"
#include "cpb_application_protocols.h"

/* A protocol for private use whose requests are executed at most once. */
#define LOCK_PROTOCOL 0xF001u
#define LOCK_NAME "com.example.lock"
/* A protocol for private use that does not use the form of requests and responses. */
#define FILES_PROTOCOL 0xF003u
#define FILES_NAME "com.example.files"
/* The most data packets of each message of the check. */
#define LONGEST_MESSAGE 2u
/* The texts of the messages. */
#define REQUEST_TEXT "open"
#define RESPONSE_TEXT "opened"
#define FILE_TEXT "file"
#define OBJECT_NAME "lamp.txt"
#define MODEL_TEXT "Lamp 3"
/* The appearance of a desk light. */
#define LAMP_APPEARANCE 0x0585u
#define OS_NAME "linux"
#define OS_VERSION "6.12"
#define ERROR_CAUSE "the bolt is stuck"

/*
 * The devices of the group that the check starts, by their line in the file: the host and two
 * members whose keys the library holds.
 */
#define DEVICES 3u
#define HOST 0u
#define ASKER 1u
#define ANSWERER 2u

/* Where the fields of an entry of the file are, in network byte order, and their lengths. */
#define ENTRY_DEVICE 0u
#define ENTRY_KIND 2u
#define ENTRY_KIND_LENGTH 2u
#define ENTRY_INDEX 4u
#define ENTRY_LENGTH 8u
#define ENTRY_NUMBER_LENGTH 4u
#define ENTRY_HEADER_LENGTH 12u
#define FILE_CAPACITY 16384u

/* The limits of the cores and of the protocols. */
#define GROUP_SIZE 4u
/* The owner key updates each core keeps: the fewest of a host. */
#define KEPT_OWNER_KEY_UPDATES 2u
#define OPEN_TRANSFERS 4u
#define QUEUED_PACKETS 2u
#define RECEIVE_WINDOW 64u
#define MESSAGE_PART 4096u
#define QUEUED_OUTPUTS 32u
#define MESSAGES 3u
#define PROTOCOLS 8u
#define ADMISSION_REQUESTS 1u
#define BOOTSTRAPPING_CODES 1u
/* How long a code of a new device stays open. */
#define CODE_SECONDS 600u

#define START_TIME 1000u
#define ENTROPY_LENGTH 48u
#define ADDRESS_LENGTH 1u
/* Rounds after which devices that still send are taken for ones that never stop. */
#define MOST_ROUNDS 64u
#define TEXT_CAPACITY 1024u

static int failures = 0;

static void expect(int holds, const char *what)
{
    if (!holds) {
        fprintf(stderr, "link_check: %s\n", what);
        failures++;
    }
}

static void done(cpb_protocols_status status, const char *what)
{
    if (status != CPB_PROTOCOLS_STATUS_OK) {
        fprintf(stderr, "link_check: %s: %s\n", what, cpb_protocols_status_text(status));
        failures++;
    }
}

/* One device: its core, its protocols, their memory, its key reference and its address. */
typedef struct device {
    void *core_memory;
    void *protocols_memory;
    cpb_core *core;
    cpb_protocols *protocols;
    /* The host of Membership Request, which then takes the events of the core; NULL if there is none. */
    cpb_membership_host *host;
    cpb_key_reference reference;
    cpb_transport_address address;
} device;

/* A number of count bytes in network byte order. */
static uint32_t network_number(const uint8_t *bytes, size_t count)
{
    uint32_t value = 0u;
    for (size_t position = 0u; position < count; position++) {
        value = (value << CHAR_BIT) | bytes[position];
    }
    return value;
}

/* Memory of at least size bytes with the alignment the core and the protocols ask for.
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

/* Confirms every record a core has waiting, as if it were stored. */
static void store_records(cpb_core *core)
{
    for (;;) {
        cpb_store store;
        memset(&store, 0, sizeof store);
        store.struct_size = (uint32_t)sizeof store;
        if (cpb_core_poll_store(core, &store) != CPB_STATUS_OK) {
            return;
        }
        if (store.offset + store.part.length == store.record_length) {
            expect(cpb_core_confirm_store(core, store.store_id, CPB_STATUS_OK, 0) == CPB_STATUS_OK,
                   "cpb_core_confirm_store confirms a record");
        }
    }
}

static int make_core(device *made, uint8_t line)
{
    static const cpb_cipher_suite suite = CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256;
    cpb_core_config config;
    uint8_t entropy[ENTROPY_LENGTH];
    size_t size = 0u;
    memset(&config, 0, sizeof config);
    config.struct_size = (uint32_t)sizeof config;
    config.cipher_suites = &suite;
    config.cipher_suite_count = 1u;
    config.device_key_location = CPB_KEY_IN_LIBRARY;
    config.default_receive_limit = LONGEST_MESSAGE;
    config.limits.max_peers = GROUP_SIZE;
    config.limits.max_open_transfers = OPEN_TRANSFERS;
    config.limits.max_queued_packets = QUEUED_PACKETS;
    config.limits.receive_window = RECEIVE_WINDOW;
    config.limits.max_hosted_members = GROUP_SIZE;
    config.limits.max_admission_requests = ADMISSION_REQUESTS;
    config.limits.max_bootstrapping_codes = BOOTSTRAPPING_CODES;
    config.limits.kept_owner_key_updates = KEPT_OWNER_KEY_UPDATES;
    config.limits.max_message_part = MESSAGE_PART;
    config.limits.max_queued_outputs = QUEUED_OUTPUTS;
    config.limits.max_log_records = QUEUED_OUTPUTS;
    config.limits.max_addresses_per_peer = 1u;
    expect(cpb_core_memory_size(&config, &size) == CPB_STATUS_OK, "cpb_core_memory_size gives a size");
    made->core_memory = aligned_memory(size);
    if (made->core_memory == NULL ||
        cpb_core_init(&made->core, made->core_memory, size, &config) != CPB_STATUS_OK) {
        expect(0, "a core is made");
        return 0;
    }
    memset(entropy, line + 1, sizeof entropy);
    expect(cpb_core_add_entropy(made->core, entropy, sizeof entropy) == CPB_STATUS_OK, "a core takes random bytes");
    return 1;
}

/* Gives a core its records of the file. */
static void load_records(cpb_core *core, uint8_t line, const uint8_t *file, size_t file_length)
{
    size_t at = 0u;
    while (at + ENTRY_HEADER_LENGTH <= file_length) {
        const uint8_t *entry = file + at;
        uint32_t length = network_number(entry + ENTRY_LENGTH, ENTRY_NUMBER_LENGTH);
        if (length > file_length - at - ENTRY_HEADER_LENGTH) {
            break;
        }
        if (entry[ENTRY_DEVICE] == line) {
            expect(cpb_core_load_record(core, (cpb_record_kind)network_number(entry + ENTRY_KIND, ENTRY_KIND_LENGTH),
                                        network_number(entry + ENTRY_INDEX, ENTRY_NUMBER_LENGTH), length, 0u,
                                        entry + ENTRY_HEADER_LENGTH, length) == CPB_STATUS_OK,
                   "a core takes each of its records back");
        }
        at += ENTRY_HEADER_LENGTH + length;
    }
    expect(at == file_length, "the file of the group is whole");
    store_records(core);
}

static int make_protocols(device *made)
{
    static const cpb_protocol_definition lock = {
        .struct_size = (uint32_t)sizeof(cpb_protocol_definition),
        .number = LOCK_PROTOCOL,
        .form = CPB_PROTOCOL_FORM_REQUEST_RESPONSE,
        .private_name = LOCK_NAME,
        .longest_request = LONGEST_MESSAGE,
        .longest_response = LONGEST_MESSAGE,
        .mode = CPB_REQUEST_MODE_AT_MOST_ONCE,
        .notifications = CPB_NOTIFICATIONS_TAKEN_ONCE_EACH,
        .longest_notification = LONGEST_MESSAGE,
    };
    static const cpb_protocol_definition files = {
        .struct_size = (uint32_t)sizeof(cpb_protocol_definition),
        .number = FILES_PROTOCOL,
        .form = CPB_PROTOCOL_FORM_OTHER,
        .private_name = FILES_NAME,
        .longest_transfer = LONGEST_MESSAGE,
    };
    cpb_protocols_config config;
    size_t size = 0u;
    memset(&config, 0, sizeof config);
    config.struct_size = (uint32_t)sizeof config;
    config.max_open_transfers = OPEN_TRANSFERS;
    config.receive_window = RECEIVE_WINDOW;
    config.limits.max_exchanges = MESSAGES;
    config.limits.longest_request_sent = LONGEST_MESSAGE;
    config.limits.max_outgoing_messages = MESSAGES;
    config.limits.longest_message_sent = LONGEST_MESSAGE;
    config.limits.max_incoming_messages = MESSAGES;
    config.limits.longest_message_taken = LONGEST_MESSAGE;
    config.limits.max_messages_per_sender = MESSAGES;
    config.limits.max_request_records = MESSAGES;
    config.limits.max_request_sources = GROUP_SIZE;
    config.limits.max_remembered_transfers = OPEN_TRANSFERS;
    config.limits.max_protocols = PROTOCOLS;
    config.limits.max_exceptions = 1u;
    config.limits.max_log_records = QUEUED_OUTPUTS;
    done(cpb_protocols_memory_size(&config, &size), "cpb_protocols_memory_size");
    made->protocols_memory = aligned_memory(size);
    if (made->protocols_memory == NULL ||
        cpb_protocols_init(&made->protocols, made->protocols_memory, size, &config, made->core) !=
            CPB_PROTOCOLS_STATUS_OK) {
        expect(0, "the protocols are made");
        return 0;
    }
    done(cpb_protocols_define_protocol(made->protocols, made->core, &lock), "cpb_protocols_define_protocol");
    done(cpb_protocols_define_protocol(made->protocols, made->core, &files), "cpb_protocols_define_protocol");
    done(cpb_protocols_define_echo(made->protocols, made->core, true), "cpb_protocols_define_echo");
    done(cpb_protocols_define_transfer_receipt(made->protocols, made->core, true),
         "cpb_protocols_define_transfer_receipt");
    done(cpb_protocols_define_object_transfer(made->protocols, made->core, true, LONGEST_MESSAGE),
         "cpb_protocols_define_object_transfer");
    done(cpb_protocols_define_membership_request(made->protocols, made->core, LONGEST_MESSAGE),
         "cpb_protocols_define_membership_request");
    done(cpb_protocols_define_device_description(made->protocols, made->core, true, LONGEST_MESSAGE,
                                                 CPB_NOTIFICATIONS_TAKEN_NONE, 0u),
         "cpb_protocols_define_device_description");
    done(cpb_protocols_set_description_texts(made->protocols, NULL, MODEL_TEXT, NULL),
         "cpb_protocols_set_description_texts");
    done(cpb_protocols_set_device_kind(made->protocols, LAMP_APPEARANCE, OS_NAME, OS_VERSION),
         "cpb_protocols_set_device_kind");
    done(cpb_protocols_set_diagnostics_mode(made->protocols, CPB_DIAGNOSTICS_DEBUG),
         "cpb_protocols_set_diagnostics_mode");
    return 1;
}

static int make_device(device *made, uint8_t line, const uint8_t *file, size_t file_length)
{
    cpb_core_state state;
    if (!make_core(made, line) || !make_protocols(made)) {
        return 0;
    }
    load_records(made->core, line, file, file_length);
    expect(cpb_core_start_session(made->core, START_TIME) == CPB_STATUS_OK, "a device starts its session");
    store_records(made->core);
    memset(&state, 0, sizeof state);
    state.struct_size = (uint32_t)sizeof state;
    expect(cpb_core_get_state(made->core, &state) == CPB_STATUS_OK, "cpb_core_get_state answers");
    made->reference = state.device;
    made->address.length = ADDRESS_LENGTH;
    made->address.bytes[0] = line;
    return 1;
}

static int same_device(const cpb_key_reference *first, const cpb_key_reference *second)
{
    return first->length == second->length && memcmp(first->bytes, second->bytes, first->length) == 0;
}

/* Gives the events of a core to its protocols. */
static void hand_over_events(device *owner)
{
    store_records(owner->core);
    for (;;) {
        cpb_event event;
        bool taken = false;
        memset(&event, 0, sizeof event);
        event.struct_size = (uint32_t)sizeof event;
        if (cpb_core_poll_event(owner->core, &event) != CPB_STATUS_OK) {
            return;
        }
        if (owner->host != NULL) {
            done(cpb_membership_host_handle_event(owner->host, owner->protocols, owner->core, START_TIME, &event,
                                                  &taken),
                 "cpb_membership_host_handle_event");
        } else {
            done(cpb_protocols_handle_event(owner->protocols, owner->core, START_TIME, &event, &taken),
                 "cpb_protocols_handle_event");
        }
    }
}

/* Carries one message of a device to those it is for; whether there was one. */
static int carry(device devices[DEVICES], unsigned from)
{
    static uint8_t message[MESSAGE_PART];
    cpb_transmit transmit;
    memset(&transmit, 0, sizeof transmit);
    transmit.struct_size = (uint32_t)sizeof transmit;
    if (cpb_core_poll_transmit(devices[from].core, &transmit) != CPB_STATUS_OK) {
        return 0;
    }
    if (transmit.part.length != transmit.message_length || transmit.part.length > sizeof message) {
        expect(0, "each message comes in one part");
        return 0;
    }
    memcpy(message, transmit.part.bytes, transmit.part.length);
    for (unsigned to = 0u; to < DEVICES; to++) {
        const cpb_destination *destination = &transmit.destination;
        int reaches = destination->kind == CPB_DESTINATION_ALL_DEVICES ||
                      (destination->kind == CPB_DESTINATION_DEVICE &&
                       same_device(&destination->device, &devices[to].reference)) ||
                      (destination->kind == CPB_DESTINATION_REPLY &&
                       destination->transport_address.bytes[0] == devices[to].address.bytes[0]);
        if (to != from && reaches) {
            /* A message that a device discards is lost: the answer is not checked. */
            (void)cpb_core_receive(devices[to].core, START_TIME, &devices[from].address, transmit.message_length, 0u,
                                   message, transmit.part.length);
            hand_over_events(&devices[to]);
        }
    }
    return 1;
}

/* Carries messages until there are none. */
static void run(device devices[DEVICES])
{
    for (unsigned round = 0u; round < MOST_ROUNDS; round++) {
        int moved = 0;
        for (unsigned from = 0u; from < DEVICES; from++) {
            hand_over_events(&devices[from]);
            while (carry(devices, from)) {
                moved = 1;
            }
            /* The core has room again, which no event says. */
            done(cpb_protocols_advance(devices[from].protocols, devices[from].core, START_TIME),
                 "cpb_protocols_advance");
        }
        if (!moved) {
            return;
        }
    }
    expect(0, "the devices stop sending");
}

static int holds_text(cpb_bytes bytes, const char *text)
{
    return bytes.length == strlen(text) && memcmp(bytes.bytes, text, bytes.length) == 0;
}

/* The next event of a device, of the kind that is expected. */
static cpb_protocols_event next_event(device *owner, cpb_protocols_event_kind kind)
{
    cpb_protocols_event event;
    memset(&event, 0, sizeof event);
    event.struct_size = (uint32_t)sizeof event;
    done(cpb_protocols_poll_event(owner->protocols, &event), "cpb_protocols_poll_event");
    expect(event.kind == kind, "an event of the expected kind");
    return event;
}

/* How the exchange ended for the device that asked. */
static cpb_protocols_exchange_ended ended(device *asker, const cpb_exchange_id *exchange, cpb_exchange_outcome outcome)
{
    cpb_protocols_event event = next_event(asker, CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED);
    expect(event.exchange.boot_count == exchange->boot_count &&
               event.exchange.exchange_number == exchange->exchange_number,
           "the event names the exchange");
    expect(event.detail.exchange_ended.outcome == outcome, "the exchange has the expected outcome");
    return event.detail.exchange_ended;
}

static cpb_exchange_id send_request(device *asker, const device *answerer)
{
    cpb_exchange_id exchange = {0u, 0u};
    done(cpb_protocols_send_request(asker->protocols, asker->core, START_TIME, &answerer->reference, LOCK_PROTOCOL,
                                    LONGEST_MESSAGE, (const uint8_t *)REQUEST_TEXT, strlen(REQUEST_TEXT), &exchange),
         "cpb_protocols_send_request");
    return exchange;
}

/* The device logged that it is executing the request already. */
static void check_log(device *owner)
{
    cpb_protocols_log_record record;
    char text[TEXT_CAPACITY];
    size_t length = 0u;
    memset(&record, 0, sizeof record);
    record.struct_size = (uint32_t)sizeof record;
    done(cpb_protocols_poll_log(owner->protocols, &record), "cpb_protocols_poll_log");
    expect(record.cause == CPB_PROTOCOLS_LOG_ALREADY_EXECUTING, "the log record has the expected cause");
    done(cpb_describe_protocols_log_record(&record, text, sizeof text, &length), "cpb_describe_protocols_log_record");
    expect(length > 0u && length == strlen(text), "a log record is described in words");
}

/* A request that is answered with a response, and one that is answered with an error. */
static void check_requests(device devices[DEVICES])
{
    device *asker = &devices[ASKER];
    device *answerer = &devices[ANSWERER];
    cpb_exchange_id exchange = send_request(asker, answerer);
    cpb_protocols_event event;
    cpb_protocols_exchange_ended end;
    uint32_t copies = 0u;
    bool taken = false;

    run(devices);
    event = next_event(answerer, CPB_PROTOCOLS_EVENT_REQUEST);
    expect(event.protocol == LOCK_PROTOCOL && event.detail.request.mode == CPB_REQUEST_MODE_AT_MOST_ONCE &&
               holds_text(event.detail.request.body, REQUEST_TEXT),
           "the request comes as it was sent");
    /* Another copy of a request that is being executed is only a record in the log. */
    done(cpb_protocols_repeat_request(asker->protocols, asker->core, START_TIME, &exchange, &copies),
         "cpb_protocols_repeat_request");
    run(devices);
    expect(copies == 2u, "cpb_protocols_repeat_request counts the copies");
    check_log(answerer);
    done(cpb_protocols_send_response(answerer->protocols, answerer->core, START_TIME, event.detail.request.request,
                                     (const uint8_t *)RESPONSE_TEXT, strlen(RESPONSE_TEXT), &taken),
         "cpb_protocols_send_response");
    run(devices);
    end = ended(asker, &exchange, CPB_EXCHANGE_OUTCOME_RESPONSE);
    expect(taken && holds_text(end.response, RESPONSE_TEXT), "the response comes as it was sent");

    exchange = send_request(asker, answerer);
    run(devices);
    event = next_event(answerer, CPB_PROTOCOLS_EVENT_REQUEST);
    done(cpb_protocols_send_error(answerer->protocols, answerer->core, START_TIME, event.detail.request.request,
                                  CPB_EXCHANGE_ERROR_EXECUTION_FAILED, ERROR_CAUSE),
         "cpb_protocols_send_error");
    run(devices);
    end = ended(asker, &exchange, CPB_EXCHANGE_OUTCOME_ERROR);
    expect(end.error_code == CPB_EXCHANGE_ERROR_EXECUTION_FAILED && holds_text(end.diagnostic, ERROR_CAUSE) &&
               strcmp(cpb_exchange_error_name(end.error_code), "execution_failed") == 0,
           "the error comes with its cause");
}

static void check_echo(device devices[DEVICES])
{
    device *asker = &devices[ASKER];
    cpb_exchange_id exchange = {0u, 0u};
    done(cpb_protocols_send_echo(asker->protocols, asker->core, START_TIME, &devices[ANSWERER].reference, NULL, 0u,
                                 &exchange),
         "cpb_protocols_send_echo");
    run(devices);
    expect(ended(asker, &exchange, CPB_EXCHANGE_OUTCOME_ECHO).round_trip_time_known, "an echo tells its time");
}

static void check_description(device devices[DEVICES])
{
    static const uint16_t asked[] = {LOCK_PROTOCOL};
    device *asker = &devices[ASKER];
    cpb_exchange_id exchange = {0u, 0u};
    cpb_protocols_exchange_ended end;
    cpb_protocol_entry entry;
    done(cpb_protocols_request_description(asker->protocols, asker->core, START_TIME, &devices[ANSWERER].reference,
                                           LONGEST_MESSAGE, asked, sizeof asked / sizeof asked[0], &exchange),
         "cpb_protocols_request_description");
    run(devices);
    end = ended(asker, &exchange, CPB_EXCHANGE_OUTCOME_DESCRIPTION);
    expect(holds_text(end.description.model, MODEL_TEXT) && end.description.entry_count == 1u,
           "a device describes itself and the protocol asked about");
    expect(end.description.appearance == LAMP_APPEARANCE && holds_text(end.description.os_name, OS_NAME) &&
               holds_text(end.description.os_version, OS_VERSION),
           "a device states its kind and its operating system");
    memset(&entry, 0, sizeof entry);
    entry.struct_size = (uint32_t)sizeof entry;
    done(cpb_get_protocol_entry(&end.description, 0u, &entry), "cpb_get_protocol_entry");
    expect(entry.number == LOCK_PROTOCOL && entry.max_transfer_length == LONGEST_MESSAGE &&
               holds_text(entry.private_name, LOCK_NAME),
           "the entry has the number, the length and the name of the protocol");
}

static void check_receipt(device devices[DEVICES])
{
    device *asker = &devices[ASKER];
    const cpb_key_reference *receiver = &devices[ANSWERER].reference;
    cpb_exchange_id exchange = {0u, 0u};
    cpb_transfer_name transfer = {0u, 0u, 0u};
    done(cpb_protocols_open_transfer(asker->protocols, asker->core, START_TIME, receiver, 1u, FILES_PROTOCOL,
                                     &transfer),
         "cpb_protocols_open_transfer");
    expect(cpb_core_send_data(asker->core, START_TIME, receiver, transfer.transfer_number, 1u, true,
                              (const uint8_t *)FILE_TEXT, strlen(FILE_TEXT)) == CPB_STATUS_OK,
           "cpb_core_send_data sends the packet of the transfer");
    run(devices);
    done(cpb_protocols_request_receipt(asker->protocols, asker->core, START_TIME, receiver, &transfer, &exchange),
         "cpb_protocols_request_receipt");
    run(devices);
    expect(ended(asker, &exchange, CPB_EXCHANGE_OUTCOME_RECEIPT).receipt == CPB_TRANSFER_RECEIPT_COMPLETE,
           "the transfer has arrived whole");
}

/* The hash of the object of the check, in the memory of a hasher. */
static cpb_object_hash hash_of_object(void)
{
    cpb_object_hash object;
    cpb_object_hasher *hasher = NULL;
    void *memory = aligned_memory(cpb_object_hasher_size());
    memset(&object, 0, sizeof object);
    if (memory == NULL) {
        expect(0, "there is memory for the hasher");
        return object;
    }
    done(cpb_object_hasher_init(&hasher, memory, cpb_object_hasher_size(),
                                CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256), "cpb_object_hasher_init");
    done(cpb_object_hasher_update(hasher, (const uint8_t *)FILE_TEXT, strlen(FILE_TEXT)), "cpb_object_hasher_update");
    done(cpb_object_hasher_finish(hasher, &object), "cpb_object_hasher_finish");
    free_aligned_memory(memory);
    return object;
}

/* The asker reads the offered object from the answerer. */
static void read_object(device devices[DEVICES], const cpb_object_request *offered)
{
    device *asker = &devices[ASKER];
    device *answerer = &devices[ANSWERER];
    cpb_object_reading *reading = NULL;
    cpb_object_request range;
    cpb_object_reading_step step;
    cpb_protocols_event event;
    cpb_exchange_id exchange = {0u, 0u};
    size_t sent = 0u;
    bool taken = false;
    void *memory = aligned_memory(cpb_object_reading_size());
    memset(&range, 0, sizeof range);
    memset(&step, 0, sizeof step);
    range.struct_size = (uint32_t)sizeof range;
    step.struct_size = (uint32_t)sizeof step;
    if (memory == NULL) {
        expect(0, "there is memory for the reading");
        return;
    }
    done(cpb_object_reading_init(&reading, memory, cpb_object_reading_size(), asker->protocols, asker->core,
                                 &offered->object, FILE_CAPACITY, &offered->object_length),
         "cpb_object_reading_init");
    done(cpb_object_reading_ask(reading, asker->protocols, asker->core, START_TIME, &answerer->reference,
                                cpb_object_range_length(LONGEST_MESSAGE), &exchange),
         "cpb_object_reading_ask");
    run(devices);
    event = next_event(answerer, CPB_PROTOCOLS_EVENT_REQUEST);
    done(cpb_protocols_read_object_request(answerer->protocols, event.detail.request.request, &range),
         "cpb_protocols_read_object_request");
    expect(range.operation == CPB_OBJECT_OPERATION_READ && range.offset == 0u, "the read names its offset");
    done(cpb_protocols_send_object_range(answerer->protocols, answerer->core, START_TIME, event.detail.request.request,
                                         strlen(FILE_TEXT), (const uint8_t *)FILE_TEXT, strlen(FILE_TEXT), &sent,
                                         &taken),
         "cpb_protocols_send_object_range");
    expect(taken && sent == strlen(FILE_TEXT), "the range holds the whole object");
    run(devices);
    event = next_event(asker, CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED);
    done(cpb_object_reading_take(reading, &event, &step), "cpb_object_reading_take");
    expect(step.kind == CPB_OBJECT_READING_WHOLE && holds_text(step.data, FILE_TEXT), "the object comes whole");
    done(cpb_object_reading_wipe(reading), "cpb_object_reading_wipe");
    free_aligned_memory(memory);
}

/* The answerer offers an object, the asker reads and stores it. */
static void check_object(device devices[DEVICES])
{
    device *asker = &devices[ASKER];
    device *answerer = &devices[ANSWERER];
    cpb_object_offer offer;
    cpb_object_request offered;
    cpb_protocols_event event;
    cpb_protocols_exchange_ended end;
    cpb_exchange_id exchange = {0u, 0u};
    cpb_object_offer_answer answer = CPB_OBJECT_OFFER_DECLINED;
    memset(&offer, 0, sizeof offer);
    memset(&offered, 0, sizeof offered);
    offer.struct_size = (uint32_t)sizeof offer;
    offered.struct_size = (uint32_t)sizeof offered;
    offer.object = hash_of_object();
    offer.object_length = strlen(FILE_TEXT);
    offer.name = OBJECT_NAME;
    done(cpb_protocols_send_object_offer(answerer->protocols, answerer->core, START_TIME, &asker->reference, &offer,
                                         &exchange),
         "cpb_protocols_send_object_offer");
    run(devices);
    event = next_event(asker, CPB_PROTOCOLS_EVENT_REQUEST);
    done(cpb_protocols_read_object_request(asker->protocols, event.detail.request.request, &offered),
         "cpb_protocols_read_object_request");
    expect(offered.operation == CPB_OBJECT_OPERATION_OFFER && holds_text(offered.name, OBJECT_NAME),
           "the offer comes with its name");
    done(cpb_protocols_answer_object_offer(asker->protocols, asker->core, START_TIME, event.detail.request.request,
                                           CPB_OBJECT_OFFER_NOTED),
         "cpb_protocols_answer_object_offer");
    run(devices);
    end = ended(answerer, &exchange, CPB_EXCHANGE_OUTCOME_RESPONSE);
    done(cpb_read_object_offer_answer(end.response.bytes, end.response.length, &answer),
         "cpb_read_object_offer_answer");
    expect(answer == CPB_OBJECT_OFFER_NOTED, "the offer is noted");
    read_object(devices, &offered);
}

/* The host answers the request it has, once the record of it is stored. */
static void answer_as_host(device devices[DEVICES])
{
    device *owner = &devices[HOST];
    uint8_t record[CPB_MAX_MEMBERSHIP_RECORD_LENGTH];
    cpb_key_reference member;
    size_t length = 0u;
    cpb_protocols_event event;
    run(devices);
    event = next_event(owner, CPB_PROTOCOLS_EVENT_REQUEST);
    expect(event.protocol == CPB_APPLICATION_PROTOCOL_MEMBERSHIP_REQUEST, "the host gets a request of Membership Request");
    done(cpb_membership_host_take_request(owner->host, owner->protocols, owner->core, START_TIME,
                                          event.detail.request.request),
         "cpb_membership_host_take_request");
    while (cpb_membership_host_poll_record(owner->host, &member, record, sizeof record, &length) ==
           CPB_PROTOCOLS_STATUS_OK) {
        expect(length > 0u && same_device(&member, &devices[ASKER].reference), "the record is that of the member");
        done(cpb_membership_host_record_stored(owner->host, owner->protocols, owner->core, START_TIME, &member, true),
             "cpb_membership_host_record_stored");
    }
    run(devices);
}

/* A member obtains a code for a new device, asks what became of it, and then leaves the group. */
static void check_membership_request(device devices[DEVICES])
{
    const cpb_membership_host_config config = {
        .struct_size = (uint32_t)sizeof(cpb_membership_host_config),
        .max_members = GROUP_SIZE,
        .max_admission_requests = ADMISSION_REQUESTS,
        .code_seconds = CODE_SECONDS,
        .suspend_leaving_members = true,
    };
    device *owner = &devices[HOST];
    device *asker = &devices[ASKER];
    const cpb_key_reference *host = &owner->reference;
    cpb_exchange_id code = {0u, 0u};
    cpb_exchange_id exchange = {0u, 0u};
    cpb_protocols_exchange_ended end;
    cpb_code_state state = CPB_CODE_STATE_UNKNOWN;
    cpb_membership_notice notice;
    cpb_code_origin origin;
    size_t size = cpb_membership_host_size(GROUP_SIZE);
    void *memory = aligned_memory(size);
    memset(&notice, 0, sizeof notice);
    notice.struct_size = (uint32_t)sizeof notice;
    memset(&origin, 0, sizeof origin);
    origin.struct_size = (uint32_t)sizeof origin;
    if (memory == NULL) {
        expect(0, "there is memory for the host");
        return;
    }
    done(cpb_membership_host_init(&owner->host, memory, size, &config), "cpb_membership_host_init");
    done(cpb_membership_host_allow(owner->host, &asker->reference, false, true), "cpb_membership_host_allow");

    done(cpb_protocols_request_code(asker->protocols, asker->core, START_TIME, host, &code),
         "cpb_protocols_request_code");
    answer_as_host(devices);
    expect(ended(asker, &code, CPB_EXCHANGE_OUTCOME_RESPONSE).response.length > 0u, "the host gives a code");
    done(cpb_protocols_request_code_state(asker->protocols, asker->core, START_TIME, host, &code, &exchange),
         "cpb_protocols_request_code_state");
    answer_as_host(devices);
    end = ended(asker, &exchange, CPB_EXCHANGE_OUTCOME_RESPONSE);
    done(cpb_read_code_state(end.response.bytes, end.response.length, &state), "cpb_read_code_state");
    expect(state == CPB_CODE_STATE_OPEN, "the code is open");
    expect(cpb_read_code_note(NULL, 0u, &origin) == CPB_PROTOCOLS_STATUS_EMPTY, "an empty note names no group member");

    done(cpb_protocols_send_leave(asker->protocols, asker->core, START_TIME, host, &exchange),
         "cpb_protocols_send_leave");
    answer_as_host(devices);
    (void)ended(asker, &exchange, CPB_EXCHANGE_OUTCOME_RESPONSE);
    done(cpb_membership_host_poll_notice(owner->host, &notice), "cpb_membership_host_poll_notice");
    expect(notice.kind == CPB_MEMBERSHIP_NOTICE_LEAVING && same_device(&notice.member, &asker->reference),
           "the host says which member is leaving");
    done(cpb_membership_host_keep_member(owner->host, owner->protocols, owner->core, START_TIME, &asker->reference),
         "cpb_membership_host_keep_member");
    run(devices);
    done(cpb_membership_host_wipe(owner->host), "cpb_membership_host_wipe");
    owner->host = NULL;
    free_aligned_memory(memory);
}

/* An entry of application data is written and found again. */
static void check_application_data(void)
{
    static const uint8_t salt[CPB_APPLICATION_DATA_SALT_LENGTH] = {1u};
    static uint8_t bytes[FILE_CAPACITY];
    const cpb_bytes value = {(const uint8_t *)FILE_TEXT, strlen(FILE_TEXT)};
    size_t length = 0u;
    cpb_application_data data;
    cpb_application_data_entry entry;
    memset(&data, 0, sizeof data);
    memset(&entry, 0, sizeof entry);
    data.struct_size = (uint32_t)sizeof data;
    entry.struct_size = (uint32_t)sizeof entry;
    done(cpb_change_application_data(NULL, 0u, FILES_NAME, &value, salt, bytes, sizeof bytes, &length),
         "cpb_change_application_data");
    done(cpb_read_application_data(bytes, length, &data), "cpb_read_application_data");
    done(cpb_find_application_data_entry(&data, FILES_NAME, &entry), "cpb_find_application_data_entry");
    expect(data.entry_count == 1u && holds_text(entry.value, FILE_TEXT), "the entry has its value");
}

static void check_group(const uint8_t *file, size_t length)
{
    device devices[DEVICES];
    int made = 1;
    memset(devices, 0, sizeof devices);
    for (unsigned line = 0u; line < DEVICES && made; line++) {
        made = make_device(&devices[line], (uint8_t)line, file, length);
    }
    if (made) {
        run(devices);
        check_requests(devices);
        check_echo(devices);
        check_description(devices);
        check_receipt(devices);
        check_object(devices);
        check_application_data();
        check_membership_request(devices);
    }
    for (unsigned line = 0u; line < DEVICES; line++) {
        if (devices[line].protocols != NULL) {
            done(cpb_protocols_wipe(devices[line].protocols), "cpb_protocols_wipe");
            expect(cpb_protocols_wipe(devices[line].protocols) == CPB_PROTOCOLS_STATUS_WRONG_STATE,
                   "protocols that were wiped are refused");
        }
        if (devices[line].core != NULL) {
            expect(cpb_core_wipe(devices[line].core) == CPB_STATUS_OK, "cpb_core_wipe erases a core");
        }
        free_aligned_memory(devices[line].protocols_memory);
        free_aligned_memory(devices[line].core_memory);
    }
}

int main(int argc, char **argv)
{
    static uint8_t file[FILE_CAPACITY];
    size_t length = 0u;
    FILE *stream = NULL;

    expect(cpb_protocols_api_version() == CPB_PROTOCOLS_API_VERSION, "the version is that of the header");
    expect(cpb_api_version() == CPB_API_VERSION, "the version of the core is that of its header");
    expect(!cpb_protocols_status_may_pass(CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT), "a wrong argument stays wrong");
    if (argc != 2 || (stream = fopen(argv[1], "rb")) == NULL) {
        expect(0, "the check is given the file of the group of four");
    } else {
        length = fread(file, 1u, sizeof file, stream);
        expect(ferror(stream) == 0 && feof(stream) != 0, "the file of the group is read whole");
        fclose(stream);
        check_group(file, length);
    }
    if (failures != 0) {
        return 1;
    }
    printf("link_check: the application protocols answer as the header describes\n");
    return 0;
}
