#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Fetches the published test vectors that the primitives of the cipher suites are checked against
first: Project Wycheproof and the NIST ACVP server, each at one commit named here.

The files are not kept in the repository. Each one is fetched from its commit into
target/vector-sources/ and must have the SHA-256 written here; a file already there with that
SHA-256 is not fetched again.

    python3 tools/fetch_vector_sources.py   fetches every file; says "source unavailable" and
                                            passes for a file that cannot be fetched, and fails
                                            for a file that is not the one named here
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CACHE_DIRECTORY = ROOT / "target" / "vector-sources"
FETCH_SECONDS = 300

WYCHEPROOF_COMMIT = "cb2308fa39a7451e03405ef4796d62dc9924d82d"
WYCHEPROOF_ADDRESS = f"https://raw.githubusercontent.com/C2SP/wycheproof/{WYCHEPROOF_COMMIT}/testvectors_v1"
ACVP_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
ACVP_ADDRESS = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{ACVP_COMMIT}/gen-val/json-files"
ACVP_FILE_NAME = "internalProjection.json"


class SourceUnavailableError(Exception):
    """A file of vectors cannot be fetched, or was not fetched before the tests ran."""


class SourceChangedError(Exception):
    """A file of vectors is not the one whose SHA-256 is written here."""


@dataclass(frozen=True)
class VectorFile:
    origin: str
    name: str
    sha256: str

    @property
    def url(self) -> str:
        if self.origin == "wycheproof":
            return f"{WYCHEPROOF_ADDRESS}/{self.name}.json"
        return f"{ACVP_ADDRESS}/{self.name}/{ACVP_FILE_NAME}"

    @property
    def path(self) -> Path:
        return CACHE_DIRECTORY / self.origin / f"{self.name}.json"


def wycheproof(name: str, sha256: str) -> VectorFile:
    return VectorFile("wycheproof", name, sha256)


def acvp(name: str, sha256: str) -> VectorFile:
    return VectorFile("acvp", name, sha256)


FILES = (
    wycheproof("aes_gcm_test", "985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7"),
    wycheproof("chacha20_poly1305_test", "fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d"),
    wycheproof("ecdh_secp256r1_ecpoint_test", "648f16d077caf2400d02331ca51f44744c72c799830c8d0595d0b18b6dd9f886"),
    wycheproof("ecdsa_secp256r1_sha256_p1363_test", "c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986"),
    wycheproof("hkdf_sha256_test", "bb2b462a38b251cb52a2aede706d6d4b62b26864f4e80c95497507ddb07c5f1e"),
    wycheproof("hkdf_sha384_test", "69ff6ea3657bb9c1b8cdffbbb4e7832353d08fd15c0d9997b03f7a6b180e3678"),
    wycheproof("hmac_sha256_test", "2d201cfa61d1bf95e6f5d07d96634b4a348b31e8eaa277ad7c8d09677b7a743f"),
    wycheproof("hmac_sha384_test", "28b9776e979dd755d852ca471043ea6cedce8b15f7a28abdf6ea9efd982b43c0"),
    wycheproof("hmac_sm3_test", "4a16f579dae3e019c656fb52d9f98f947c5e7096a9dad2806defb96b22bfeeb8"),
    wycheproof("mldsa_44_sign_seed_test", "cc12df1c6c7dd5591195151ed2ae98708bf5de2df24bb06dc00b031f7c60b8cd"),
    wycheproof("mldsa_44_verify_test", "f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e"),
    wycheproof("mldsa_65_sign_seed_test", "e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0"),
    wycheproof("mldsa_65_verify_test", "1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034"),
    wycheproof("mldsa_87_sign_seed_test", "6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e"),
    wycheproof("mldsa_87_verify_test", "54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14"),
    wycheproof("mlkem_768_keygen_seed_test", "fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4"),
    wycheproof("mlkem_768_encaps_test", "9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713"),
    wycheproof("mlkem_768_test", "c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90"),
    wycheproof("mlkem_1024_keygen_seed_test", "cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5"),
    wycheproof("mlkem_1024_encaps_test", "da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e"),
    wycheproof("mlkem_1024_test", "17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a"),
    wycheproof("sm4_gcm_test", "425295e9974806b4a0635fb17c653757a049c4e5877596f991b7b371ceca0640"),
    wycheproof("x25519_test", "35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d"),
    acvp("ML-DSA-keyGen-FIPS204", "d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c"),
    acvp("ML-DSA-sigGen-FIPS204", "ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6"),
    acvp("ML-DSA-sigVer-FIPS204", "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a"),
    acvp("ML-KEM-keyGen-FIPS203", "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713"),
    acvp("ML-KEM-encapDecap-FIPS203", "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055"),
    acvp("SLH-DSA-keyGen-FIPS205", "37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592"),
    acvp("SLH-DSA-sigGen-FIPS205", "88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347"),
    acvp("SLH-DSA-sigVer-FIPS205", "fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0"),
)

FILES_BY_NAME = {vector_file.name: vector_file for vector_file in FILES}


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fetch(vector_file: VectorFile) -> bool:
    """Puts the file into the cache; True if it had to be fetched."""
    if vector_file.path.exists() and sha256_of(vector_file.path) == vector_file.sha256:
        return False
    try:
        with urllib.request.urlopen(vector_file.url, timeout=FETCH_SECONDS) as response:  # noqa: S310
            data = response.read()
    except (urllib.error.URLError, TimeoutError) as error:
        raise SourceUnavailableError(f"{vector_file.url}: {error}") from error
    digest = hashlib.sha256(data).hexdigest()
    if digest != vector_file.sha256:
        raise SourceChangedError(f"{vector_file.url} has SHA-256 {digest}, not {vector_file.sha256}")
    vector_file.path.parent.mkdir(parents=True, exist_ok=True)
    partial = vector_file.path.with_suffix(".partial")
    partial.write_bytes(data)
    partial.replace(vector_file.path)
    return True


def load(name: str) -> Any:
    """The parsed file of vectors, from the cache; raises SourceUnavailableError if it is not there."""
    vector_file = FILES_BY_NAME[name]
    if not vector_file.path.exists():
        raise SourceUnavailableError(f"{vector_file.url} not fetched (python3 tools/fetch_vector_sources.py)")
    if sha256_of(vector_file.path) != vector_file.sha256:
        raise SourceChangedError(f"{vector_file.path} is not the file with SHA-256 {vector_file.sha256}")
    return json.loads(vector_file.path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.parse_args(argv)
    failed = False
    for vector_file in FILES:
        try:
            fetched = fetch(vector_file)
        except SourceUnavailableError as error:
            print(f"source unavailable: {error}")
            continue
        except SourceChangedError as error:
            print(f"error: {error}", file=sys.stderr)
            failed = True
            continue
        print(f"{'fetched' if fetched else 'already here'}: {vector_file.origin}/{vector_file.name}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
