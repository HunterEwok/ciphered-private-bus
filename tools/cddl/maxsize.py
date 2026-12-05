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
# The largest frame body of a signature suite (R-FMT-12). An object that carries
# no key and no signature of a suite travels in both and fits the smaller.
FRAMES = {"classical": 16384, "post-quantum": 32767}
FRAME = min(FRAMES.values())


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
MLDSA = [4, B(1952)]
SIG = B(64)
SIG_ML = B(3309)
SIG_SLH = B(7856)
XWING_CT, TAG = 1120, 16
# The signature suite of a root generation (R-KEY-10): one algorithm for
# the root, device, presence, stream, and introduction keys.
SUITES = {"classical": (P256, SIG), "post-quantum": (MLDSA, SIG_ML)}


def hpke(plain):
    return B(XWING_CT + len(enc(plain)) + TAG)


def aead(plain):
    return B(len(enc(plain)) + TAG)


def msg(t, obj):
    return {0: t, 1: enc(obj)}


def halt(kind, h, sigs):
    return {0: 12, 1: kind, 2: enc(h), 3: B(32), 4: sigs, 5: B(32), 6: sigs}


# ---------------- largest plaintexts, the same in both suites ----------------
name64 = "x" * 64
# data + pad <= 4096: the two-header split is the largest encoding
pub_content = max(
    ({1: 65535, 2: B(d), 3: B(4096 - d), 4: B(32)} if d < 4096
     else {1: 65535, 2: B(4096), 4: B(32)}
     for d in range(1, 4097)),
    key=lambda m: len(enc(m)))
command = {1: 64, 2: B(4096), 3: 1, 4: 1, 5: 2**32 - 1}
reply_plain = {1: 65535, 2: "x" * 256, 3: B(4096), 4: SEQ, 5: 2**32 - 1, 6: B(16)}

cp_head = {1: B(32), 2: SEQ, 3: SEQ}
SLOTS = 32768
ENTRY = B(40)
cp_rest = {4: SEQ - 1, 5: B(32), 6: SLOTS, 7: B(32), 8: [SLOTS, ENTRY], 9: [B(32)] * 32}
entry_proof = [SLOTS, ENTRY, B(480)]
rc_head = {1: B(32), 2: SEQ}
claim_body = {1: B(32), 2: B(32), 3: SEQ, 4: SEQ, 5: XWING}
grant_header = {1: B(32), 2: B(32), 3: SEQ, 4: SEQ, 5: SEQ, 6: B(16), 7: B(32),
                8: SEQ, 9: B(32), 10: U53, 11: B(16)}
CHUNK_HEADER = B(62)


def build(suite):
    """The largest instance of every object in one signature suite."""
    KEY, S = SUITES[suite]
    passport = {1: B(32), 2: SEQ, 3: SLOTS, 4: KEY, 5: 2**24 - 1, 6: KEY,
                7: [[B(32), B(8), B(8)]] * 128, 8: S}
    checkpoint = [cp_head, cp_rest, S]
    rc_rest = {3: KEY, 4: B(32)}
    pub_header = {1: B(32), 2: B(32), 3: SEQ, 4: PUB, 5: SEQ, 6: SEQ,
                  7: B(16), 8: B(32), 9: 1024, 10: SEQ, 11: KEY}
    intro_sealed = {1: KEY, 2: name64, 3: KEY, 4: S, 5: S}
    intro_request = [{1: B(32), 2: SEQ, 3: KEY, 4: SEQ, 5: hpke(intro_sealed)}, S]
    call_body = {1: B(32), 2: B(32), 3: B(32), 4: B(32), 5: B(16), 6: SEQ, 7: SEQ,
                 8: SEQ, 9: hpke(command)}
    claim = [claim_body, S]
    signed = {
        "Passport": (4, passport),
        "Checkpoint": (5, checkpoint),
        "RootChange": (6, [rc_head, rc_rest, SIG_SLH]),
        "Call": (26, [call_body, S]),
        "SealClaim": (7, claim),
        "JoinRequest": (8, [{1: B(32), 2: B(32), 3: SEQ, 4: SEQ, 5: enc(intro_request)}, S]),
        "IntroHello": (40, [{1: B(32), 2: SEQ}, S]),
        "IntroRequest": (41, intro_request),
        "KeyRequest": (9, [{1: B(32), 2: B(32), 3: B(32), 4: B(16), 5: SEQ, 6: SEQ,
                            7: B(16)}, S]),
        "KeyGrant": (16, [grant_header, B(1168), S]),
        "Publication": (17, [pub_header, aead(pub_content), S]),
    }
    plain = {
        "Auth": {0: 2, 1: S},
        "BusKeys": {0: 43, 1: B(32), 2: SLH, 3: KEY, 4: B(32)},
        "HaltProof(Checkpoint)": {0: 12, 1: 5, 2: enc(checkpoint), 3: enc(checkpoint),
                                  4: entry_proof, 5: entry_proof},
        "DeviceProof(Publication)": {0: 13, 11: KEY, 1: 17, 2: enc(pub_header), 3: B(32),
                                     4: S, 5: enc(pub_header), 6: B(32), 7: S},
        "DeviceProof(KeyGrant)": {0: 13, 11: KEY, 1: 16, 2: enc(grant_header), 3: B(32),
                                  4: S, 5: enc(grant_header), 6: B(32), 7: S},
        "DeviceProof(Chunk)": {0: 13, 11: KEY, 1: 19, 2: CHUNK_HEADER, 3: B(32), 4: S,
                               5: CHUNK_HEADER, 6: B(32), 7: S,
                               8: enc(pub_header), 9: B(32), 10: S},
        "DeviceProof(SealClaim)": {0: 13, 11: KEY, 1: 7, 2: enc(claim_body), 4: S,
                                   5: enc(claim_body), 7: S},
        "Refusal": {0: 28, 1: B(32), 2: B(32), 3: B(32), 4: B(32), 5: 1, 6: enc(claim)},
    }
    inner = {"IntroSealed": intro_sealed}
    return dict(signed=signed, plain=plain, inner=inner, passport=passport, rc_rest=rc_rest,
                pub_header=pub_header)


# The names the negative examples use: the classical suite.
_c = build("classical")
passport, rc_rest, pub_header = _c["passport"], _c["rc_rest"], _c["pub_header"]

# ---------------- objects that carry no key and no signature of a suite ----------------
neutral = {
    # the new root key of an algorithm unknown to version 1 (R-KEY-10)
    "RootChange, unknown algorithm": (6, [rc_head, {3: [15, B(4096)], 4: B(32)}, SIG_SLH]),
}
plain_msgs = {
    "LinkInit": {0: 14, 1: XWING},
    "LinkReply": {0: 15, 1: B(1120)},
    "Hello": {0: 1, 1: list(range(65408, 65536)), 2: B(16), 3: B(32), 4: SEQ, 5: SEQ,
              6: B(32), 7: 1, 8: B(32), 9: B(32)},
    "Get": {0: 3, 1: 9, 4: B(32)},
    "Page": {0: 20, 1: B(5120)},
    "PageList": {0: 21, 1: B(8192)},
    "NotFound": {0: 10, 1: 8, 4: B(32), 5: B(16), 6: PUB, 7: SEQ},
    "RelayRefusal": {0: 11, 1: B(32), 2: 5},
    "HaltProof(RootChange)": halt(6, rc_head, SIG_SLH),
    "ChunkGet": {0: 18, 1: B(32), 2: B(16), 3: PUB, 4: SEQ},
    "NonceRequest": {0: 24, 1: B(32), 2: B(32), 3: B(32)},
    "Nonce": {0: 25, 1: B(32), 2: B(32), 3: B(32), 4: B(16)},
    "Reply": {0: 27, 1: B(32), 2: B(32), 3: B(32), 4: B(32), 5: aead(reply_plain)},
    "IntroAbort": {0: 42, 1: 3},
    **{k: v for k, v in _c["plain"].items()},
}

inner = {  # decoded on their own (R-FMT-4)
    "PubContent": pub_content, "Command": command, "ReplyPlain": reply_plain,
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
    rows.append((name, size, depth(value), longest(value), FRAMES.get(name[1], FRAME) - size, ok))


SUITE_KEYS = set(_c["plain"])
table = {}
for suite in SUITES:
    built = build(suite)
    for name, (t, obj) in built["signed"].items():
        report((name, suite), name, obj, msg(t, obj))
    for name, m in built["plain"].items():
        report((name, suite), name.split("(")[0], m)
    for name, v in built["inner"].items():
        report((name + " (plaintext)", suite), name, v)
for name, (t, obj) in neutral.items():
    report((name, None), name.split(",")[0], obj, msg(t, obj))
for name, m in plain_msgs.items():
    if name not in SUITE_KEYS:
        report((name, None), name.split("(")[0], m)
for name, v in inner.items():
    report((name + " (plaintext)", None), name, v)
order = []
for (name, suite), size, dp, ln, room, ok in rows:
    if name not in table:
        table[name] = {}
        order.append(name)
    table[name][suite] = (size, dp, ln, room, ok)
print(f"{'object':30} {'classical':>9} {'post-quantum':>12} {'depth':>5} {'items':>5} {'room':>6} {'room pq':>7}  schema")
for name in order:
    e = table[name]
    if None in e:
        size, dp, ln, room, ok = e[None]
        a, b, room_pq = str(size), "same", "same"
    else:
        (a, dp, ln, room, ok1), (b, _, _, room_pq, ok2) = e["classical"], e["post-quantum"]
        ok = ok1 and ok2
    print(f"{name:30} {a:>9} {b:>12} {dp:5} {ln:5} {room:6} {room_pq:>7}  {'ok' if ok else 'FAIL'}")
# Extension fields: every object that carries them may carry EXT bytes of
# them (R-FMT-14), and an object that carries others carries theirs too.
EXT = 512
carries = {"JoinRequest": 2, "HaltProof(Checkpoint)": 2, "DeviceProof(Publication)": 2, "DeviceProof(KeyGrant)": 2,
           "DeviceProof(Chunk)": 1, "DeviceProof(SealClaim)": 2, "Refusal": 2}
no_ext = {"LinkInit", "LinkReply", "Auth", "Page", "PageList", "BusKeys",
          "HaltProof(RootChange)"}
LINK = 8 + 2 + TAG  # link record: counter, frame length, tag (B.4)
print()
for suite, frame in FRAMES.items():
    tight = []
    for name in order:
        if name in no_ext or name.endswith("(plaintext)"):
            continue
        size = table[name].get(suite, table[name].get(None))[0]
        n = carries.get(name, 1)
        tight.append((frame - size - n * EXT, name, size, n))
    room, name, size, n = min(tight)
    print(f"Tightest with extension fields, {suite}: {name}, {size} + {n} x {EXT} = "
          f"{size + n * EXT} bytes, {room} bytes of the {frame}-byte frame left")
    assert room >= 0, "extension fields"
    print(f"Link record, {suite}: {LINK} bytes around the frame body; largest record "
          f"{frame + LINK} bytes")
for name, err in failures:
    print("\nFAIL", name, "\n", err[:800])
assert all(r[2] <= 4 for r in rows), "depth"
assert all(r[4] >= 0 for r in rows), "frame"
sys.exit(1 if failures else 0)
