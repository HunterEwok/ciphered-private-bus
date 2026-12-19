/*
 * SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 HunterEwok
 *
 * Links a C11 program against the static library and calls each function it exports, through
 * include/cpb.h alone. Exits with 0 when every answer is the one the header describes.
 */

#include <stdio.h>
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

static int failures = 0;

static void expect(int condition, const char *what)
{
    if (!condition) {
        fprintf(stderr, "link_check: %s\n", what);
        failures++;
    }
}

int main(void)
{
    cpb_suite_lengths lengths;
    const char *text = NULL;

    expect(cpb_api_version() == CPB_API_VERSION, "cpb_api_version is the version of the header");
    expect(cpb_build_features() == (uint32_t)(EXPECTED_BUILD_FEATURES),
           "cpb_build_features names exactly the parts of this build");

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

    if (failures != 0) {
        return 1;
    }
    printf("link_check: every exported function answers as the header describes\n");
    return 0;
}
