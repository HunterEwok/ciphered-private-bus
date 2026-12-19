#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Runs the captured devices of a conformance test run: tools/cpb_device/server.py says the
protocol. The conformance tests start it with the Python of the pinned environment
(tools/requirements.txt) and talk to it over its standard input and output."""

import sys

from cpb_device.server import serve

if __name__ == "__main__":
    serve(sys.stdin, sys.stdout)
