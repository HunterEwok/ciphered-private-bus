# Test Vectors

Test vectors for an implementation of Ciphered Private Bus: byte strings and what the
[message format](../docs/spec/format.md) and the
[application protocols](../docs/spec/application-protocols.md), with
[Object Transfer](../docs/spec/object-transfer.md) and
[Membership Request](../docs/spec/membership-request.md), say an implementation does with them.
Every file is JSON, those of the format one for each cipher suite, and names the section of the text
behind each case. Byte strings are lowercase hexadecimal.

| Directory | What it holds | Schema |
| --- | --- | --- |
| `format/` | messages, packet contents and structures, and whether a receiver takes them, with the value it reads, or discards them, with the check of the [interface](../docs/spec/api.md), Appendix A.6 | `schema.json` |
| `crypto/` | what the algorithms of a cipher suite give where the format uses them: the key schedule, references, binders, signatures, key encapsulation, packets and the exchange of the short bootstrapping code; and the owner key pairs that seeds determine ([interface](../docs/spec/api.md), Section 8.1) | `crypto-schema.json` |
| `application-protocols/` | messages of the application protocols and what their receiver does with them, application data and object hashes | `application-protocols-schema.json` for `messages.json`, `object-transfer-schema.json` for `object-transfer.json`, `membership-request-schema.json` for `membership-request.json` |
| `sources/` | the examples that the texts defining the algorithms print (RFCs and drafts), each with the section it comes from, and key pairs from the published tests of the NIST ACVP server and of OpenSSL | none: one file for each text |

A signature or an encapsulation in these files is an input to signature verification or `Decap`.
An implementation signs and encapsulates with its own fresh randomness, and the bytes it makes are
never compared with these: a signature it makes is checked by verifying it, and an encapsulation
by opening it.

## Message Vectors

A vector of `format/` is read as `read_as` says: `message` as bytes from the transport,
`packet_content` as the plaintext of an opened packet, `structure` as a structure the implementation
builds itself. With `outcome` `accept` the reader takes the bytes and reads `value`; with `discard`
it discards them, and `check` names the check of Appendix A.6. Where bytes break more than one rule,
`check` is the first in the order of the reading: the major version (Section 3.6); then the checks
of Section 3.5 in the order it lists them, the kind (a kind the cipher suite does not define
included, Section 4.2), the cipher suite, the length, a malformed list, a number outside its values
and a tail; then the checks that need the state of the receiver; and the signature and `Decap` last.
The vectors read each case with no state, so none of them fails at a check of state. A message inside
another is read in the same order.

`check` is `null` where the format leaves open which of two checks names the discard: a cipher
suite the receiver does not implement together with a wrong `length`, and a kind the cipher suite
does not define together with a wrong `length`, and a kind the cipher suite does not define in a
message that carries another cipher suite. The bytes are discarded all the same. A kind the cipher
suite does not define is named `CPB_CHECK_UNKNOWN_KIND` by a group member and a host, or, in a message
that carries another cipher suite, `CPB_CHECK_CIPHER_SUITE`; a device that holds no group may name
another check.

A vector too long to write out, a packet of suite 0x0005 of about 30 MB, gives its first bytes in
`bytes` and the rest in `then_repeated`: the receiver is given `bytes` followed by `count` copies of
`byte`. Such a vector, when accepted, gives no `value`, which would hold all those bytes.

A group copy (Section 11.5) and the recovery key proof in it (Section 6.9) are never sent on the
network: the application gives them to a device. Their vectors are read as `message` all the same,
since both are messages with a header, and each shows how the bytes are read, not whether a device
takes the copy.

A few cases follow from sentences of the format that the structures alone do not show: the permissions of
a line beside a GroupState in the same structure are checked against its `line_count` (Section 5),
and hold no index of the line itself (Section 6.2); a LineSet read before its group state is known is
checked by what holds at every `line_count` up to `max_members`: no index above `max_members - 1`, no
empty set in a form that is not empty, and no form that Section 5 would not choose for its indexes
and runs at any `line_count`; a `group_state_number` of `closure_state_number` makes every message
and packet content that names a group state malformed, the group closure aside (Section 13.1); a
DisplayNames has at least one member name (Sections 6.1 and 6.3); a packet whose `sealed` holds no more than its tag, with no byte of
plaintext (Section 9.1), is malformed before any key is looked up and is not counted under
Section 9.10; in suite 0x0005 a packet of weight P, the weight of the longest packet of the suite
(Section 9.2), is read, and a heavier one is malformed before any key is looked up.

Every signature in an accepted vector verifies under one of the keys in `signing_keys`, the
signatures of the structures and messages inside it included, and an accepted signed structure names
its `signer` and the `signature_content` its signature covers. `group` is the Group of the group in
which every vector is read: a signed structure that carries a Group signs over the same Group again,
and one that carries none signs over this one (Section 3.4). A new device announcement signs the
NewDeviceContentUnnamed of Section 8.2 in its well-formed case, for a code the new device issued,
and the NewDeviceContentNamed of the Group the code names in its cases for a code the host issued.
Where a structure carries owner key updates beside a `group_state`, as a HostLine and a
GroupStateUpdatePacketContent do, that group state and the `group_state_certificate` beside it are
of the Group of epoch w + 1 that the last update reaches: the recovery key that the update reveals
confirmed the owner key of that epoch, which signed the group state (Sections 6.5, 6.10, 7.4 and
9.7). In that Group the recovery key is `recovery_after_update`, whose hash each owner key update
holds. The recovery key proof of a GroupCopy is of the Group its last update reaches; its group
state is of that Group too, or, in the case that says so, of the Group its update begins at (Section
11.5). The other byte strings, such as hashes, do not match what they name.

`KeyContext` (Section 10.2) names, after `sender_boot_count` and after `receiver_boot_count`, the
encapsulation that carried each side's secret, by its `EncapsulationRef`: the `RefHash` of the
encapsulation under the label `"CPB encapsulation reference"`, Nh bytes (Section 10.4). Its length is
13 + Nko + 7 × Nh bytes.

## Vectors of the Application Protocols

A vector of `application-protocols/messages.json` is one message: `bytes` is what the data packets of its transfer
carry, one after another, in a transfer of the protocol `application_protocol`. The number 0xF001 stands
for a protocol for private use that has the form Request and Response and takes every body. `outcome` says
what the receiver does ([application protocols](../docs/spec/application-protocols.md)):

| `outcome` | What the receiver does |
| --- | --- |
| `accept` | it takes the message and reads `value` |
| `discard` | it discards the message without an answer (Sections 3.2 and 3.6, line 1) |
| `malformed_request` | the responder answers the request with this error (Section 3.6, line 9) |
| `response_not_understood` | this is the outcome of the exchange for the requester (Section 3.5) |

Each vector is read with no regard to what the receiver remembers: a request is one of the session
it names and was not taken before, and a response or an error answers an exchange that has no outcome
yet, of a request the vector fits. The responder can send to the requester and has room. `value` has
the fields of the message, with the body of a protocol of the document in its own fields; bytes a later
version may add after the fields (Section 2.3) are not in it. `diagnostic` is `null` where the receiver
ignores the one it was sent (Section 3.9).

`application-protocols/object-transfer.json` holds the vectors of the application protocol
[Object Transfer](../docs/spec/object-transfer.md), in three lists. Section numbers here are of that document:

- `messages`: messages of protocol 0x0004, read as those of `messages.json`. `hash_length` is the length
  of an object hash in the cipher suite the message is for. `answers` names, for a response whose reading
  needs it, the request it answers. With `outcome` `not_supported` the responder answers the request with
  this error (Section 8).
- `application_data`: the bytes of application data (Section 6.1). With `accept` they are well formed and
  hold `value`; with `malformed` they are not.
- `object_hashes`: the object hash of `content` (Section 2.3) in `cipher_suite`.

`application-protocols/membership-request.json` holds the vectors of the application protocol
[Membership Request](../docs/spec/membership-request.md): messages of protocol 0x0005, read as those of
`messages.json` in a group of `cipher_suite`. `answers` is the operation of the request that a response or an
error answers. The host allows the group member to bring new devices and has no code of it that awaits a
decision, so that `not_supported` and `malformed_request` follow from the bytes alone (Section 3.5). A whole
code is in `code` and the digits of a short one in `digits`.

## Cryptographic Vectors of the Bus

Each section of a file of `crypto/` is a list of cases of one operation of the suite layer:

| Section | Operation | Pass |
| --- | --- | --- |
| `expand_with_label` | `ExpandWithLabel(secret, label, context, length)`, Section 10.1; `label` is Label as the operation takes it, without the `"CPB "` that `KDFLabel` puts before it | `kdf_label` and `output` equal |
| `ref_hash` | `RefHash(label, value)`, Section 10.4; `label` is whole, `"CPB "` included, as the operation takes it | `ref_hash_input` and `hash` equal |
| `packet_keys` | the key schedule of each exchange, in each direction, Section 10.2 | `key_context`, `ikm`, `prk`, `key`, `iv` and `key_pointer` equal; `key_context` names the exchange, the suite, `keys.group` and the two devices of `direction` by their references, sessions and `boot_count`; `key`, `iv` and `key_pointer` are Nk, Nn and Nkp bytes; each `secret_of_*` is what `Decap` of `encapsulation_of_*` gives under the session private key of the other device in `keys` |
| `binders` | the binder of Section 10.3 | `binder_input`, with the label `"CPB binder"`, and `binder` equal |
| `signatures` | `Verify(public_key, signature_content, signature)`, Section 4.9 | as `result` says; the cases of the signer `recovery` are of a recovery key proof (Section 6.9), whose kind keeps it from being read as an owner key update or a group closure, which the same key signs; in a suite whose keys are points, `Verify` also refuses a public key off the curve, with a coordinate not below p or, in suite 0x0005, outside the subgroup of order q: no check of form refuses such a key before it; in suite 0x0001 an ECDSA signature (r, n - s) verifies as (r, s) does, since FIPS 186-5, Section 6.4.2, sets no bound on s; in the case of the key off the curve the signature verifies by the arithmetic alone, so that only the check of the curve equation refuses it. The case whose x is p more than that of a point does not show a missing check of x < p: a signature under it would need the private key of a point with x below 2^256 - p, which is one point in 2^32 on P-256 and curveSM2 and out of reach on the curves of suite 0x0005 |
| `key_encapsulation` | `Decap(encapsulation, private_key)`, or `Encap(public_key)` where `operation` is `Encap` | as `result` says; a valid `Decap` gives `shared_secret`; in X-Wing the X25519 part is taken as RFC 7748 takes u, its top bit masked and a result of all zeros passed on to the combiner; in suite 0x0005 a point of small order is a point of the curve, and `Encap` and `Decap` refuse it because the shared point is the point at infinity (Section 4.7); where keys are points, a case holds a point with x + p in the place of x, which `Encap` or `Decap` would take if it read x modulo p |
| `packets` | `AEAD-Open(record_key, nonce, header, ciphertext)` of Section 9.2 | as `result` says; a valid case gives `content`. `nonce` and `record_key` come from `key`, `iv` and `sequence_number` (in suite 0x0005 `record_key` is `TLSTREE(key, sequence_number)`). In suite 0x0005 `nonce` is written as Section 9.2 makes it, before the first bit is set to zero for MGM (Section 4.7) |
| `short_code` | the exchange of the short bootstrapping code, Section 8.6: SPAKE2+ in suites 0x0001 to 0x0004, SESPAKE in suite 0x0005, with the host as device A and the new device as device B; absent in suite 0x0006 | `run` gives every value of one exchange by its name in RFC 9383 or RFC 8133, from the code, `pbkdf_salt` and `pbkdf_iterations` to `K_shared`, which is the third part of `ikm` of the `short_code` exchange in `packet_keys`; each case of `refused` changes the run, and the side it names refuses it; in SESPAKE the new device refuses at Steps 10, 23 and 24 of RFC 8133, Section 4.3, and the host at Steps 15 and 29 and on a MAC_B that does not verify, a key the case gives being the one that side computes; in SPAKE2+ the new device refuses a `confirm_p` that does not verify, and each side refuses a share that makes Z the point at infinity (RFC 9383, Section 6); in both exchanges a share with x + p in the place of x would be taken if x were read modulo p |
| `owner_key_seeds` | the owner key pair that a seed determines, Section 8.1 of the [interface](../docs/spec/api.md): in suites 0x0001, 0x0005 and 0x0006 the seed is the private key d, its most significant byte first | a `valid` case gives `public_key`; an `invalid` one, a seed of another length or a d outside its range, gives no key pair; `source` says where the key pair is published. The case of GM/T 0003.5 is published as a signature: its `public_key` is the one under which that signature verifies |

`result` is `valid` where the operation succeeds with the values the case gives and `invalid` where it
fails. The private keys are in the form that
`keys.private_key_form` names, since the format does not define one.

## Published Vectors

Each algorithm of a cipher suite is also checked against the vectors that its standard and Project
Wycheproof publish. The files are not copied here; each is named by its commit and SHA-256.

- Project Wycheproof, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`, directory testvectors_v1:
  `aes_gcm_test`, `chacha20_poly1305_test`, `sm4_gcm_test`, `hmac_sha256_test`, `hmac_sha384_test`,
  `hmac_sm3_test`, `hkdf_sha256_test`, `hkdf_sha384_test`, `ecdsa_secp256r1_sha256_p1363_test`,
  `ecdh_secp256r1_ecpoint_test`, `x25519_test`, `mldsa_44_verify_test`, `mldsa_65_verify_test`,
  `mldsa_87_verify_test`, `mldsa_44_sign_seed_test`, `mldsa_65_sign_seed_test`,
  `mldsa_87_sign_seed_test`, `mlkem_768_keygen_seed_test`, `mlkem_1024_keygen_seed_test`,
  `mlkem_768_encaps_test`, `mlkem_1024_encaps_test`, `mlkem_768_test`, `mlkem_1024_test`.
- NIST ACVP server, commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, file
  `gen-val/json-files/<name>/internalProjection.json`: `ML-DSA-keyGen-FIPS204`,
  `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204`, `ML-KEM-keyGen-FIPS203`,
  `ML-KEM-encapDecap-FIPS203`, `SLH-DSA-keyGen-FIPS205`, `SLH-DSA-sigGen-FIPS205`,
  `SLH-DSA-sigVer-FIPS205`.

An implementation passes them through the functions of its suite layer, the operations of
Section 4.9, and only with the parameters the format uses; a case with other parameters is outside
the bus and is skipped:

- **Authenticated encryption.** Only nonces of Nn bytes and tags of 16 bytes: the cases of
  `aes_gcm_test` and `sm4_gcm_test` with another `ivSize` or `tagSize` are skipped. `valid` cases
  seal to the given ciphertext and tag and open to the message; `invalid` cases fail to open.
- **HMAC and HKDF.** Only tags of the full hash length; an HKDF output longer than 255 × Nh bytes
  fails.
- **ECDSA P-256.** The P1363 file, because a signature of the format is r and s, 32 bytes each
  (Section 4.3); every case is a call of `Verify`.
- **DHKEM over P-256.** The ECDH cases with a public key of 65 bytes, an uncompressed point, give
  the shared value of the DH of DHKEM; a compressed point, or a key that is not on the curve, is
  refused (Section 4.9).
- **X25519.** The DH inside X-Wing, which checks neither its input nor its result: an `acceptable`
  case gives the shared value of the case like a `valid` one.
- **ML-DSA and SLH-DSA.** Only the pure form with an empty context (Section 4.4): cases with another
  context or a pre-hash are skipped. A signing case is passed by verifying the signature made, not
  by comparing it with the case's; key generation from a seed and verification cases compare and
  decide as given.
- **ML-KEM.** Key generation from the seed d || z compares the keys; `Encap` must refuse every
  public key the case marks invalid (the check of FIPS 203, Section 7.2), and an encapsulation it
  makes must open with `Decap` to its own shared secret; `Decap` cases compare the shared secret,
  implicit rejection included.

GOST R 34.10-2012, GOST R 34.11-2012, Kuznyechik, MGM, TLSTREE, SM2, SM3 and the HKDF and HMAC of
suites 0x0005 and 0x0006 have no Wycheproof files; their published examples are those of `sources/`.
