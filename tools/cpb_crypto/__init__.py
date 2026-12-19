# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The algorithms of the cipher suites of the message format (format.md, Section 4), for the tools
that write and check the vectors of the bus.

Each algorithm is taken from a library pinned in tools/requirements.txt or written here from the
text that defines it, and each is first checked against the vectors that its own defining text or a
published collection gives (tools/crypto_tests/). Nothing here is used by the implementation under
test.
"""
