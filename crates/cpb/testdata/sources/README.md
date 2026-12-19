# Test vectors from primary sources

The unit tests of the cryptography in `crates/cpb/src/crypto/` read these files. `SHA256SUMS`
holds the checksum of each file as it is here, and `REUSE.toml` at the root of the repository
names the copyright and license of each source.

| File | Source | What is here |
| --- | --- | --- |
| `ecdsa_secp256r1_sha256_p1363_test.json` | [Project Wycheproof](https://github.com/C2SP/wycheproof), commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`, directory testvectors_v1 | the whole file |
| `ecdh_secp256r1_ecpoint_test.json` | the same | the whole file |
| `chacha20_poly1305_test.json` | the same | the whole file |
| `hkdf_sha256_test.json` | the same | the whole file |
| `hmac_sha256_test.json` | the same | the whole file |
| `hpke-dhkem-p256-hkdf-sha256-base.json` | `test-vectors.json` of the [HPKE draft repository](https://github.com/cfrg/draft-irtf-cfrg-hpke), commit `b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb`, the vectors of RFC 9180, Appendix A (file SHA-256 `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6`) | the entries with `mode` 0, `kem_id` 16 and `kdf_id` 1, in their order, written as a JSON array with a final newline |
| `hmac_drbg_sha256_no_reseed.rsp` | the file HMAC_DRBG.rsp of the folder drbgvectors_no_reseed in the [CAVP DRBG test vectors](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/drbg/drbgtestvectors.zip) (file SHA-256 `9fdd7f11dbbe75e0a7e19c6ae57660008dd4e74672ebb67119cab287c7aa5a79`) | the sections headed `[SHA-256]`, line endings as LF, spaces at line ends removed |
| `hmac_drbg_sha256_pr_false.rsp` | the file HMAC_DRBG.rsp of the folder drbgvectors_pr_false in the same archive (file SHA-256 `4b7d03d4fb48c738c76baf09bd67d054514682f4fee36ff8741bec2ccd77b8d4`) | the same selection |

The whole HPKE file (5.9 MB) and the CAVP archive (13.7 MB) hold vectors of algorithms the bus does
not use; only the vectors of the algorithms of the bus are kept.
