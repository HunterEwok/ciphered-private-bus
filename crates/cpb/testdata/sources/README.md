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
| `acvp-ml-dsa-44-keygen.json` | the file internalProjection.json of the folder gen-val/json-files/ML-DSA-keyGen-FIPS204 of the [ACVP server of NIST](https://github.com/usnistgov/ACVP-Server), commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (file SHA-256 `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c`) | the test groups with `parameterSet` ML-DSA-44 |
| `acvp-ml-dsa-44-siggen-pure.json` | the file internalProjection.json of the folder gen-val/json-files/ML-DSA-sigGen-FIPS204 of the [ACVP server of NIST](https://github.com/usnistgov/ACVP-Server), commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (file SHA-256 `ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6`) | the test groups with `parameterSet` ML-DSA-44, `signatureInterface` external, `preHash` pure and `externalMu` false |
| `acvp-ml-dsa-44-sigver-pure.json` | the file internalProjection.json of the folder gen-val/json-files/ML-DSA-sigVer-FIPS204 of the [ACVP server of NIST](https://github.com/usnistgov/ACVP-Server), commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (file SHA-256 `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a`) | the same selection |
| `acvp-slh-dsa-sha2-192s-keygen.json` | the file internalProjection.json of the folder gen-val/json-files/SLH-DSA-keyGen-FIPS205 of the [ACVP server of NIST](https://github.com/usnistgov/ACVP-Server), commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (file SHA-256 `37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592`) | the test groups with `parameterSet` SLH-DSA-SHA2-192s |
| `acvp-slh-dsa-sha2-192s-siggen-pure.json` | the file internalProjection.json of the folder gen-val/json-files/SLH-DSA-sigGen-FIPS205 of the [ACVP server of NIST](https://github.com/usnistgov/ACVP-Server), commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (file SHA-256 `88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347`) | the test groups with `parameterSet` SLH-DSA-SHA2-192s, `signatureInterface` external and `preHash` pure |
| `acvp-slh-dsa-sha2-192s-sigver-pure.json` | the file internalProjection.json of the folder gen-val/json-files/SLH-DSA-sigVer-FIPS205 of the [ACVP server of NIST](https://github.com/usnistgov/ACVP-Server), commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (file SHA-256 `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0`) | the same selection |
| `mldsa_44_sign_seed_test.json` | the same as the files of Wycheproof above (file SHA-256 `cc12df1c6c7dd5591195151ed2ae98708bf5de2df24bb06dc00b031f7c60b8cd`) | the whole file, the letter omega in its comments written as the JSON escape `\u03c9` |
| `mldsa_44_verify_test.json` | the same (file SHA-256 `f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e`) | the same |
| `mlkem_768_encaps_test.json` | the same | the whole file |
| `mlkem_1024_test.json` | the same as the files of Wycheproof above (file SHA-256 `17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a`) | the whole file, the three characters of a power of two in a comment (superscript minus, one and six) written as JSON escapes |
| `mlkem_1024_encaps_test.json` | the same | the whole file |
| `aes_gcm_test.json` | the same | the whole file |
| `hkdf_sha384_test.json` | the same | the whole file |
| `hmac_sha384_test.json` | the same | the whole file |
| `acvp-ml-dsa-65-keygen.json` | the file internalProjection.json of the folder gen-val/json-files/ML-DSA-keyGen-FIPS204 of the [ACVP server of NIST](https://github.com/usnistgov/ACVP-Server), commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (file SHA-256 `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c`) | the test groups with `parameterSet` ML-DSA-65 |
| `acvp-ml-dsa-65-siggen-pure.json` | the file internalProjection.json of the folder gen-val/json-files/ML-DSA-sigGen-FIPS204 of the [ACVP server of NIST](https://github.com/usnistgov/ACVP-Server), commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (file SHA-256 `ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6`) | the test groups with `parameterSet` ML-DSA-65, `signatureInterface` external, `preHash` pure and `externalMu` false |
| `acvp-ml-dsa-65-sigver-pure.json` | the file internalProjection.json of the folder gen-val/json-files/ML-DSA-sigVer-FIPS204 of the [ACVP server of NIST](https://github.com/usnistgov/ACVP-Server), commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (file SHA-256 `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a`) | the same selection |
| `mldsa_65_sign_seed_test.json` | the same as the files of Wycheproof above (file SHA-256 `e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0`) | the whole file, the letter omega in its comments written as the JSON escape `\u03c9` |
| `mldsa_65_verify_test.json` | the same as the files of Wycheproof above (file SHA-256 `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034`) | the whole file, the letter omega in its comments written as the JSON escape `\u03c9` |
| `acvp-ml-dsa-87-keygen.json` | the file internalProjection.json of the folder gen-val/json-files/ML-DSA-keyGen-FIPS204 of the [ACVP server of NIST](https://github.com/usnistgov/ACVP-Server), commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (file SHA-256 `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c`) | the test groups with `parameterSet` ML-DSA-87 |
| `acvp-ml-dsa-87-siggen-pure.json` | the file internalProjection.json of the folder gen-val/json-files/ML-DSA-sigGen-FIPS204 of the [ACVP server of NIST](https://github.com/usnistgov/ACVP-Server), commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (file SHA-256 `ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6`) | the test groups with `parameterSet` ML-DSA-87, `signatureInterface` external, `preHash` pure and `externalMu` false |
| `acvp-ml-dsa-87-sigver-pure.json` | the file internalProjection.json of the folder gen-val/json-files/ML-DSA-sigVer-FIPS204 of the [ACVP server of NIST](https://github.com/usnistgov/ACVP-Server), commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (file SHA-256 `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a`) | the same selection |
| `mldsa_87_sign_seed_test.json` | the same as the files of Wycheproof above (file SHA-256 `6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e`) | the whole file, the letter omega in its comments written as the JSON escape `\u03c9` |
| `mldsa_87_verify_test.json` | the same as the files of Wycheproof above (file SHA-256 `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14`) | the whole file, the letter omega in its comments written as the JSON escape `\u03c9` |

The whole HPKE file (5.9 MB) and the CAVP archive (13.7 MB) hold vectors of algorithms the bus does
not use; only the vectors of the algorithms of the bus are kept.

The ACVP files hold the vectors of every parameter set; only the test groups named above are kept,
in their order, each whole, written on 19 December 2026 as a JSON array with an indent of one space
and a final newline. That selection and that layout are the only changes to the work of NIST, which
is the source of these vectors. The vectors of X-Wing are those of Appendix C of
draft-connolly-cfrg-xwing-kem-11, in `../vectors-3109c2f/sources/xwing.json`, and those of HPKE with
ML-KEM-1024 are those of Appendix A.3 of draft-ietf-hpke-pq-05, in
`../vectors-3109c2f/sources/hpke_pq.json`.
