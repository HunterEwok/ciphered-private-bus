/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 HunterEwok
 *
 * The memory functions of the C library, for a target without an operating system, where a compiler
 * may come without this header. Their code is in the runtime that every Rust program holds.
 */

#ifndef CPB_MLDSA_NATIVE_STRING_H
#define CPB_MLDSA_NATIVE_STRING_H

#include <stddef.h>

void *memcpy(void *destination, const void *source, size_t length);
void *memmove(void *destination, const void *source, size_t length);
void *memset(void *destination, int value, size_t length);
int memcmp(const void *first, const void *second, size_t length);

#endif
