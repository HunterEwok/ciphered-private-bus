# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks HPKE in base mode (tools/cpb_crypto/hpke.py) against the cases of [RFC9180] and
[HPKE-PQ], Appendix A, that use a KEM, a KDF and an AEAD of a cipher suite of the bus: the recipient
side, which a device takes in format.md, Section 11, from Decap to the exported value.

    python3 -m unittest discover -s tools/crypto_tests
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cpb_crypto import aead, hashing, hpke, kem
from test_primitive_sources import raw, source_cases

# The identifiers of [RFC9180], Section 7, and [HPKE-PQ], Section 8, that the cases use.
KEMS: dict[int, Any] = {0x0010: kem.DHKEM_P256_HKDF_SHA256, 0x0042: kem.MLKEM1024, 0x647A: kem.XWING}
HASHES = {0x0001: hashing.SHA256, 0x0002: hashing.SHA384}
AEADS: dict[int, Any] = {0x0002: aead.AES_256_GCM, 0x0003: aead.CHACHA20_POLY1305}


def suite_of(case: dict[str, Any]) -> hpke.HpkeSuite:
    return hpke.HpkeSuite(
        KEMS[case["kem_id"]],
        HASHES[case["kdf_id"]],
        AEADS[case["aead_id"]],
        case["kem_id"],
        case["kdf_id"],
        case["aead_id"],
    )


def hpke_cases() -> list[dict[str, Any]]:
    return source_cases("rfc9180", "hpke") + source_cases("hpke_pq", "hpke")


class BaseMode(unittest.TestCase):
    def test_recipient_key_pair(self) -> None:
        for case in hpke_cases():
            with self.subTest(kem_id=case["kem_id"]):
                scheme = KEMS[case["kem_id"]]
                if isinstance(scheme, kem.Dhkem):
                    public = scheme.group.public_key(raw(case["skRm"]))
                else:
                    public = scheme.key_pair(raw(case["skRm"]))[1]
                self.assertEqual(public.hex(), case["pkRm"])

    def test_recipient_context(self) -> None:
        for case in hpke_cases():
            with self.subTest(kem_id=case["kem_id"]):
                suite = suite_of(case)
                self.assertEqual(suite.kem.decap(raw(case["enc"]), raw(case["skRm"])).hex(), case["shared_secret"])
                context = suite.setup_base_receiver(raw(case["enc"]), raw(case["skRm"]), raw(case["info"]))
                self.assertEqual(
                    (context.key.hex(), context.base_nonce.hex(), context.exporter_secret.hex()),
                    (case["key"], case["base_nonce"], case["exporter_secret"]),
                )

    def test_encryptions(self) -> None:
        for case in hpke_cases():
            suite = suite_of(case)
            context = suite.setup_base_receiver(raw(case["enc"]), raw(case["skRm"]), raw(case["info"]))
            for encryption in case["encryptions"]:
                with self.subTest(kem_id=case["kem_id"], sequence_number=encryption["sequence_number"]):
                    nonce = context.compute_nonce(int(encryption["sequence_number"]))
                    self.assertEqual(nonce.hex(), encryption["nonce"])
                    sealed = suite.aead.seal(context.key, nonce, raw(encryption["aad"]), raw(encryption["pt"]))
                    self.assertEqual(sealed.hex(), encryption["ct"])
                    opened = suite.aead.open(context.key, nonce, raw(encryption["aad"]), sealed)
                    self.assertEqual(opened, raw(encryption["pt"]))

    def test_sequential_open(self) -> None:
        """The context opens the first encryption and refuses it again under the next number."""
        for case in hpke_cases():
            with self.subTest(kem_id=case["kem_id"]):
                suite = suite_of(case)
                context = suite.setup_base_receiver(raw(case["enc"]), raw(case["skRm"]), raw(case["info"]))
                first = case["encryptions"][0]
                self.assertEqual(context.open(raw(first["aad"]), raw(first["ct"])), raw(first["pt"]))
                with self.assertRaises(hpke.HpkeError):
                    context.open(raw(first["aad"]), raw(first["ct"]))

    def test_exports(self) -> None:
        for case in hpke_cases():
            suite = suite_of(case)
            context = suite.setup_base_receiver(raw(case["enc"]), raw(case["skRm"]), raw(case["info"]))
            for export in case["exports"]:
                with self.subTest(kem_id=case["kem_id"], exporter_context=export["exporter_context"]):
                    value = context.export(raw(export["exporter_context"]), int(export["L"]))
                    self.assertEqual(value.hex(), export["exported_value"])


if __name__ == "__main__":
    unittest.main()
