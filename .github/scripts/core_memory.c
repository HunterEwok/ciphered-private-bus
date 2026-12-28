// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

// Prints the memory in bytes that the core asks for one cipher suite and the limits of a device.
// .github/scripts/release_kit.py runs it for the devices of .github/release.toml.
//
// Usage: core_memory SUITE LIMIT... DEFAULT_RECEIVE_LIMIT, the limits in the order of cpb_core_limits.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "cpb.h"

enum {
    LIMIT_COUNT = sizeof(cpb_core_limits) / sizeof(uint32_t),
    SUITE_ARGUMENT = 1,
    FIRST_LIMIT_ARGUMENT = 2,
    ARGUMENT_COUNT = FIRST_LIMIT_ARGUMENT + LIMIT_COUNT + 1,
    ANY_BASE = 0,
    WRONG_USE = 2
};

static uint32_t number(const char *text) {
    return (uint32_t)strtoul(text, NULL, ANY_BASE);
}

int main(int argc, char **argv) {
    if (argc != ARGUMENT_COUNT) {
        fprintf(stderr, "usage: core_memory SUITE LIMIT... DEFAULT_RECEIVE_LIMIT, with %d limits\n", (int)LIMIT_COUNT);
        return WRONG_USE;
    }
    const cpb_cipher_suite suite = (cpb_cipher_suite)number(argv[SUITE_ARGUMENT]);
    uint32_t limits[LIMIT_COUNT];
    for (int index = 0; index < LIMIT_COUNT; index++) {
        limits[index] = number(argv[FIRST_LIMIT_ARGUMENT + index]);
    }
    cpb_core_config config = {
        .struct_size = sizeof config,
        .cipher_suites = &suite,
        .cipher_suite_count = 1,
        .device_key_location = CPB_KEY_IN_LIBRARY,
        .default_receive_limit = number(argv[FIRST_LIMIT_ARGUMENT + LIMIT_COUNT]),
    };
    // The limits are the numbers of cpb_core_limits in their order, and nothing else is in it.
    uint32_t *fields = (uint32_t *)&config.limits;
    for (int index = 0; index < LIMIT_COUNT; index++) {
        fields[index] = limits[index];
    }
    size_t size = 0;
    const cpb_status status = cpb_core_memory_size(&config, &size);
    if (status != CPB_STATUS_OK) {
        fprintf(stderr, "cpb_core_memory_size: status %d\n", (int)status);
        return EXIT_FAILURE;
    }
    printf("%lu\n", (unsigned long)size);
    return EXIT_SUCCESS;
}
