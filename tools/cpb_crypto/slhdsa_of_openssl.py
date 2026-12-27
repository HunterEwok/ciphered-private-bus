# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""SLH-DSA of the OpenSSL that the system has (EVP_PKEY-SLH-DSA(7) and EVP_SIGNATURE-SLH-DSA(7), from OpenSSL 3.5 on).

It gives the same bytes as the slh-dsa library in a fraction of the time. An earlier OpenSSL has no
SLH-DSA, and a system may have none at all: `openssl_with` gives nothing then, and the caller takes the library.
"""

from __future__ import annotations

import ctypes
import ctypes.util
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import cache

SUCCESS = 1
YES = 1
# OSSL_PARAM_INTEGER and OSSL_PARAM_OCTET_STRING of openssl/core.h.
INTEGER = 1
OCTET_STRING = 5

POINTER = ctypes.c_void_p
TEXT = ctypes.c_char_p
SIZE = ctypes.c_size_t
STATUS = ctypes.c_int
SIZE_FILLED_IN = ctypes.POINTER(ctypes.c_size_t)


class Parameter(ctypes.Structure):
    """OSSL_PARAM(3). An array of them ends with one that is all zeros."""

    _fields_ = (
        ("key", TEXT),
        ("data_type", ctypes.c_uint),
        ("data", POINTER),
        ("data_size", SIZE),
        ("return_size", SIZE),
    )


# What each function used here gives and takes.
FUNCTIONS: dict[str, tuple[type | None, tuple[type, ...]]] = {
    "EVP_SIGNATURE_fetch": (POINTER, (POINTER, TEXT, TEXT)),
    "EVP_SIGNATURE_free": (None, (POINTER,)),
    "EVP_PKEY_new_raw_private_key_ex": (POINTER, (POINTER, TEXT, TEXT, TEXT, SIZE)),
    "EVP_PKEY_get_raw_public_key": (STATUS, (POINTER, TEXT, SIZE_FILLED_IN)),
    "EVP_PKEY_free": (None, (POINTER,)),
    "EVP_PKEY_CTX_new_from_name": (POINTER, (POINTER, TEXT, TEXT)),
    "EVP_PKEY_CTX_new_from_pkey": (POINTER, (POINTER, POINTER, TEXT)),
    "EVP_PKEY_CTX_set_params": (STATUS, (POINTER, POINTER)),
    "EVP_PKEY_CTX_free": (None, (POINTER,)),
    "EVP_PKEY_keygen_init": (STATUS, (POINTER,)),
    "EVP_PKEY_generate": (STATUS, (POINTER, ctypes.POINTER(POINTER))),
    "EVP_PKEY_sign_message_init": (STATUS, (POINTER, POINTER, POINTER)),
    "EVP_PKEY_sign": (STATUS, (POINTER, TEXT, SIZE_FILLED_IN, TEXT, SIZE)),
    "ERR_clear_error": (None, ()),
}


class OpensslError(Exception):
    """A function of OpenSSL that did not succeed, by its name."""


@dataclass(frozen=True)
class SlhDsaOfOpenssl:
    library: ctypes.CDLL
    algorithm: bytes

    def _call(self, name: str, *arguments: object) -> None:
        if getattr(self.library, name)(*arguments) != SUCCESS:
            raise OpensslError(name)

    @contextmanager
    def _made(self, make: str, free: str, *arguments: object) -> Iterator[ctypes.c_void_p]:
        """What `make` gives, until the end of the block."""
        made = getattr(self.library, make)(*arguments)
        if not made:
            raise OpensslError(make)
        try:
            yield made
        finally:
            getattr(self.library, free)(made)

    def public_key(self, seed: bytes, length: int) -> bytes:
        """The public key, of `length` bytes, from the seed SK.seed || SK.prf || PK.seed."""
        held = ctypes.create_string_buffer(seed, len(seed))
        parameters = (Parameter * 2)(Parameter(b"seed", OCTET_STRING, ctypes.addressof(held), len(seed)))
        key = POINTER()
        with self._made("EVP_PKEY_CTX_new_from_name", "EVP_PKEY_CTX_free", None, self.algorithm, None) as context:
            self._call("EVP_PKEY_keygen_init", context)
            self._call("EVP_PKEY_CTX_set_params", context, parameters)
            self._call("EVP_PKEY_generate", context, ctypes.byref(key))
        try:
            return self._filled(length, lambda buffer, size: ("EVP_PKEY_get_raw_public_key", key, buffer, size))
        finally:
            self.library.EVP_PKEY_free(key)

    def sign(self, private_key: bytes, message: bytes, length: int) -> bytes:
        """The deterministic signature, of `length` bytes, of the message in its pure form with an empty context."""
        yes = ctypes.c_int(YES)
        parameters = (Parameter * 2)(Parameter(b"deterministic", INTEGER, ctypes.addressof(yes), ctypes.sizeof(yes)))
        name = self.algorithm
        with (
            self._made("EVP_SIGNATURE_fetch", "EVP_SIGNATURE_free", None, name, None) as signature,
            self._made(
                "EVP_PKEY_new_raw_private_key_ex", "EVP_PKEY_free", None, name, None, private_key, len(private_key)
            ) as key,
            self._made("EVP_PKEY_CTX_new_from_pkey", "EVP_PKEY_CTX_free", None, key, None) as context,
        ):
            self._call("EVP_PKEY_sign_message_init", context, signature, parameters)
            return self._filled(
                length, lambda buffer, size: ("EVP_PKEY_sign", context, buffer, size, message, len(message))
            )

    def _filled(self, length: int, call: Callable[..., tuple[object, ...]]) -> bytes:
        """The `length` bytes that a function writes into a buffer."""
        buffer = ctypes.create_string_buffer(length)
        size = ctypes.c_size_t(length)
        name, *arguments = call(buffer, ctypes.byref(size))
        self._call(str(name), *arguments)
        return buffer.raw[: size.value]


@cache
def openssl_with(algorithm: str) -> SlhDsaOfOpenssl | None:
    """The OpenSSL of the system, if it has the algorithm."""
    path = ctypes.util.find_library("crypto")
    if not path:
        return None
    try:
        library = ctypes.CDLL(path)
        for name, (given, taken) in FUNCTIONS.items():
            function = getattr(library, name)
            function.restype, function.argtypes = given, taken
    except (OSError, AttributeError):
        return None
    found = library.EVP_SIGNATURE_fetch(None, algorithm.encode(), None)
    # A search that finds nothing leaves an error behind, which another user of the library would read.
    library.ERR_clear_error()
    if not found:
        return None
    library.EVP_SIGNATURE_free(found)
    return SlhDsaOfOpenssl(library, algorithm.encode())
