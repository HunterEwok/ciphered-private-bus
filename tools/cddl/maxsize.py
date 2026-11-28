#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Build the largest instance of every CPB v1 object, check it against the
CDDL schema, and report encoded size, nesting depth and container length.

Encoding follows the strict profile of R-FMT-1..4. Sizes include the
message wrapper {0: t, 1: bstr(object)} where the object travels in one.
"""
import hashlib, os, subprocess, sys, tempfile

SEQ = 2**31 - 1
U53 = 2**53 - 1
PUB = 2**53 - 2  # the largest publication number (R-LIM-3)
FRAME = 16384


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([major << 5 | ai]) + n.to_bytes(width, "big")
    raise ValueError(n)


def enc(v):
    if isinstance(v, bool) or v is None:
        raise TypeError("not in profile")
    if isinstance(v, int):
        assert 0 <= v <= U53, v
        return head(0, v)
    if isinstance(v, (bytes, bytearray)):
        return head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode()
        return head(3, len(b)) + b
    if isinstance(v, list):
        assert len(v) <= 128, len(v)
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        assert len(v) <= 128, len(v)
        keys = sorted(v)
        assert all(isinstance(k, int) and 0 <= k <= 65535 for k in keys)
        return head(5, len(v)) + b"".join(enc(k) + enc(v[k]) for k in keys)
    raise TypeError(type(v))


def depth(v):
    if isinstance(v, list):
        return 1 + max((depth(x) for x in v), default=0)
    if isinstance(v, dict):
        return 1 + max((depth(x) for x in v.values()), default=0)
    return 0


def longest(v):
    if isinstance(v, (list, dict)):
        items = v if isinstance(v, list) else list(v.values())
        return max([len(v)] + [longest(x) for x in items])
    return 0


B = lambda n: b"\xff" * n
sha = lambda b: hashlib.sha256(b).digest()

P256 = [1, B(65)]
XWING = [2, B(1216)]
SLH = [3, B(32)]
SIG = B(64)
SIG_PQ = B(7856)
XWING_CT, TAG = 1120, 16


def hpke(plain):
    return B(XWING_CT + len(enc(plain)) + TAG)


def aead(plain):
    return B(len(enc(plain)) + TAG)


def msg(t, obj):
    return {0: t, 1: enc(obj)}


# ---------------- largest plaintexts ----------------
name64 = "x" * 64
intro_sealed = {1: P256, 2: name64, 3: P256, 4: SIG, 5: SIG}
intro_request = [{1: B(32), 2: SEQ, 3: P256, 4: SEQ,
                  5: B(XWING_CT + len(enc(intro_sealed)) + TAG)}, SIG]
# data + pad <= 4096: the two-header split is the largest encoding
pub_content = max(
    ({1: 65535, 2: B(d), 3: B(4096 - d), 4: B(32)} if d < 4096
     else {1: 65535, 2: B(4096), 4: B(32)}
     for d in range(1, 4097)),
    key=lambda m: len(enc(m)))
command = {1: 64, 2: B(4096), 3: 1, 4: 1, 5: 2**32 - 1}
reply_plain = {1: 65535, 2: "x" * 256, 3: B(4096), 4: SEQ, 5: 2**32 - 1, 6: B(16)}

# ---------------- objects ----------------
pp_head = {1: B(32), 2: SEQ, 3: SEQ}
pp_rest = {4: P256, 5: B(1), 6: P256, 7: [[B(32), B(8), B(8)]] * 128, 8: SIG}
cp_head = {1: B(32), 2: SEQ, 3: SEQ}
cp_rest = {4: 2**23 - 128, 5: [B(32)] * 128, 6: SEQ + 1, 7: [B(32)] * 32}
rc_head = {1: B(32), 2: SEQ}
rc_rest = {3: P256, 4: B(32)}
pub_header = {1: B(32), 2: B(32), 3: SEQ, 4: PUB, 5: SEQ, 6: SEQ,
              7: B(16), 8: B(32), 9: 1024, 10: SEQ, 11: P256}
claim_body = {1: B(32), 2: B(32), 3: SEQ, 4: SEQ, 5: XWING}
grant_header = {1: B(32), 2: B(32), 3: SEQ, 4: SEQ, 5: SEQ, 6: B(16), 7: B(32),
                8: SEQ, 9: B(32), 10: U53, 11: B(16)}
CHUNK_HEADER = B(62)


def objects(root_sig):
    o = {}
    o["Passport"] = (4, [pp_head, pp_rest, root_sig])
    o["Checkpoint"] = (5, [cp_head, cp_rest, root_sig])
    o["RootChange"] = (6, [rc_head, rc_rest, SIG_PQ])
    # the new root key of an algorithm unknown to version 1 (R-KEY-10)
    o["RootChange, unknown algorithm"] = (6, [rc_head, {3: [15, B(4096)], 4: B(32)}, SIG_PQ])
    # a call may be signed by the root key (R-CALL-4)
    call_body = {1: B(32), 2: B(32), 3: B(32), 4: B(32), 5: B(16), 6: SEQ, 7: SEQ,
                 8: SEQ, 9: hpke(command)}
    o["Call"] = (26, [call_body, root_sig])
    return o


common = {
    "SealClaim": (7, [claim_body, SIG]),
    "JoinRequest": (8, [{1: B(32), 2: B(32), 3: SEQ, 4: SEQ, 5: enc(intro_request)}, SIG]),
    "IntroHello": (40, [{1: B(32), 2: SEQ}, SIG]),
    "IntroRequest": (41, intro_request),
    "KeyRequest": (9, [{1: B(32), 2: B(32), 3: B(32), 4: B(16), 5: SEQ, 6: SEQ,
                        7: B(16)}, SIG]),
    "KeyGrant": (16, [grant_header, B(1168), SIG]),
    "Publication": (17, [pub_header, aead(pub_content), SIG]),
}


def halt(kind, h, sigs):
    return {0: 12, 1: kind, 2: enc(h), 3: B(32), 4: sigs, 5: B(32), 6: sigs}


plain_msgs = {
    "LinkInit": {0: 14, 1: XWING},
    "LinkReply": {0: 15, 1: B(1120)},
    "Hello": {0: 1, 1: list(range(65408, 65536)), 2: B(16), 3: B(32), 4: SEQ, 5: SEQ,
              6: B(32), 7: 1, 8: B(32), 9: B(32)},
    "Auth": {0: 2, 1: SIG},
    "Get": {0: 3, 1: 9, 4: B(32)},
    "Page": {0: 20, 1: B(8192)},
    "NotFound": {0: 10, 1: 8, 4: B(32), 5: B(16), 6: PUB, 7: SEQ},
    "BusKeys": {0: 43, 1: B(32), 2: SLH, 3: P256, 4: B(32)},
    "RelayRefusal": {0: 11, 1: B(32), 2: 5},
    "HaltProof(Passport, ES256)": halt(4, pp_head, SIG),
    "HaltProof(Checkpoint, PQ root)": halt(5, cp_head, SIG_PQ),
    "HaltProof(RootChange)": halt(6, rc_head, SIG_PQ),
    "DeviceProof(Publication)": {0: 13, 11: P256, 1: 17, 2: enc(pub_header), 3: B(32), 4: SIG,
                                 5: enc(pub_header), 6: B(32), 7: SIG},
    "DeviceProof(KeyGrant)": {0: 13, 11: P256, 1: 16, 2: enc(grant_header), 3: B(32), 4: SIG,
                              5: enc(grant_header), 6: B(32), 7: SIG},
    "DeviceProof(Chunk)": {0: 13, 11: P256, 1: 19, 2: CHUNK_HEADER, 3: B(32), 4: SIG,
                           5: CHUNK_HEADER, 6: B(32), 7: SIG,
                           8: enc(pub_header), 9: B(32), 10: SIG},
    "DeviceProof(SealClaim)": {0: 13, 11: P256, 1: 7, 2: enc(claim_body), 4: SIG,
                               5: enc(claim_body), 7: SIG},
    "ChunkGet": {0: 18, 1: B(32), 2: B(16), 3: PUB, 4: SEQ},
    "NonceRequest": {0: 24, 1: B(32), 2: B(32), 3: B(32)},
    "Nonce": {0: 25, 1: B(32), 2: B(32), 3: B(32), 4: B(16)},
    "Reply": {0: 27, 1: B(32), 2: B(32), 3: B(32), 4: B(32), 5: aead(reply_plain)},
    "Refusal": {0: 28, 1: B(32), 2: B(32), 3: B(32), 4: B(32), 5: 1,
                6: enc(common["SealClaim"][1])},
    "IntroAbort": {0: 42, 1: 3},
}

inner = {  # decoded on their own (R-FMT-4)
    "IntroSealed": intro_sealed, "PubContent": pub_content, "Command": command,
    "ReplyPlain": reply_plain,
}

SCHEMA = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "docs", "spec", "cpb.cddl"
)


def validate(rule, value):
    with tempfile.TemporaryDirectory() as d:
        schema = os.path.join(d, "s.cddl")
        with open(schema, "w") as f:
            f.write(f"start = {rule}\n" + open(SCHEMA).read())
        inst = os.path.join(d, "i.cbor")
        with open(inst, "wb") as f:
            f.write(enc(value))
        r = subprocess.run(["cddl", schema, "validate", inst], capture_output=True, text=True)
        bad = [l for l in (r.stdout + r.stderr).splitlines() if "Unused rule" not in l]
        return r.returncode == 0 and not bad, "\n".join(bad)


rows, failures = [], []


def report(name, rule, value, wrapped=None):
    ok, err = validate(rule, value)
    if not ok:
        failures.append((name, err))
    size = len(enc(wrapped if wrapped is not None else value))
    rows.append((name, size, depth(value), longest(value), FRAME - size, ok))


for name, (t, obj) in {**objects(SIG), **common}.items():
    report(name, name.split(",")[0], obj, msg(t, obj))
for name, (t, obj) in objects(SIG_PQ).items():
    if not name.startswith("RootChange"):
        report(name + " (PQ root sig)", name, obj, msg(t, obj))
for name, m in plain_msgs.items():
    report(name, name.split("(")[0], m)
for name, v in inner.items():
    report(name + " (plaintext)", name, v)
print(f"{'object':34} {'bytes':>6} {'depth':>5} {'items':>5} {'room':>6}  schema")
for name, size, dp, ln, room, ok in rows:
    print(f"{name:34} {size:6} {dp:5} {ln:5} {room:6}  {'ok' if ok else 'FAIL'}")
LINK = 8 + 2 + TAG  # link record: counter, frame length, tag (B.4)
print(f"\nLink record: {LINK} bytes around the frame body; largest record {FRAME + LINK} bytes")
for name, err in failures:
    print("\nFAIL", name, "\n", err[:800])
assert all(r[2] <= 4 for r in rows), "depth"
assert all(r[4] >= 0 for r in rows), "frame"
sys.exit(1 if failures else 0)
