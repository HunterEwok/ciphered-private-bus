# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""A second implementation of the message format of the bus, for test vectors and cross-checks.

It reads every structure from docs/spec/format-schema.json and adds by hand, from
docs/spec/format.md, what the schema does not hold: which kind each message has, which bytes of a
field hold a whole message, and the values each field allows. It shares no code with any other
implementation of the bus.
"""
