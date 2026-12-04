#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Negative examples: instances the CDDL schema must reject.

Every case except the extension field must print 'rejected'.
"""
import os, sys
sys.argv = ["x"]
_here = os.path.dirname(os.path.abspath(__file__))
__file__ = os.path.join(_here, "maxsize.py")
exec(open(__file__).read().split("rows, failures")[0])
cases = {
 "Passport, 129 permits": ("Passport", {**passport, 7: [[B(32),B(8),B(8)]]*129}),
 "Get root change with device": ("Get", {0:3,1:3,2:B(32)}),
 "Get passport by slot 0": ("Get", {0:3,1:5,3:0}),
 "Get passport by slot 32769": ("Get", {0:3,1:5,3:32769}),
 "Get page hashes without a root": ("Get", {0:3,1:10}),
 "Command lossy from the target with credit": ("Command", {1:1,3:1,4:2,5:5}),
 "Command ordered from the target without credit": ("Command", {1:1,3:2,4:1}),
 "Command with one mode": ("Command", {1:1,3:1}),
 "Refusal code 1 with nonce": ("Refusal", {0:28,1:B(32),2:B(32),3:B(32),4:B(32),5:1,7:B(16)}),
 "Hello version 0": ("Hello", {0:1,1:[0],2:B(16),3:B(32),4:1,5:1,6:B(32),7:1,8:B(32),9:B(32)}),
 "Hello version 65536": ("Hello", {0:1,1:[65536],2:B(16),3:B(32),4:1,5:1,6:B(32),7:1,8:B(32),9:B(32)}),
 "Hello without the streams field": ("Hello", {0:1,1:[1],2:B(16),3:B(32),4:1,5:1,6:B(32),8:B(32),9:B(32)}),
 "Hello without the record identifiers": ("Hello", {0:1,1:[1],2:B(16),3:B(32),4:1,5:1,6:B(32),7:1}),
 "LinkInit with a context field": ("LinkInit", {0:14,1:1,2:XWING}),
 "LinkInit with an extension field": ("LinkInit", {0:14,1:XWING,300:0}),
 "Auth with an extension field": ("Auth", {0:2,1:SIG,300:0}),
 "IntroSealed with SLH signature": ("IntroSealed", {1:P256,2:"x",4:SIG_SLH}),
 "IntroSealed without signature": ("IntroSealed", {1:P256,2:"n"}),
 "Reply ct 18 bytes": ("Reply", {0:27,1:B(32),2:B(32),3:B(32),4:B(32),5:B(18)}),
 "Publication with SLH signature": ("Publication", [pub_header, B(100), SIG_SLH]),
 "Publication with chunk count 0": ("Publication", [{**pub_header, 10:0}, B(100), SIG]),
 "Unknown critical field 10 in Hello": ("Hello", {0:1,1:[1],2:B(16),3:B(32),4:1,5:1,6:B(32),7:1,8:B(32),9:B(32),10:0}),
 "Extension field 300 in Hello": ("Hello", {0:1,1:[1],2:B(16),3:B(32),4:1,5:1,6:B(32),7:1,8:B(32),9:B(32),300:0}),
 "HaltProof kind 6 with a P-256 signature": ("HaltProof", halt(6, rc_head, SIG)),
 "HaltProof with an extension field": ("HaltProof", {**plain_msgs["HaltProof(Checkpoint)"], 300:0}),
 "HaltProof of two passports": ("HaltProof", {0:12,1:4,2:B(40),3:B(32),4:SIG,5:B(32),6:SIG}),
 "HaltProof with a path of 16 hashes": ("HaltProof", {**plain_msgs["HaltProof(Checkpoint)"], 4:[1,B(40),B(512)]}),
 "Device identifier of 16 bytes": ("NonceRequest", {0:24,1:B(32),2:B(16),3:B(32)}),
 "DeviceProof claim with content hash": ("DeviceProof", {**plain_msgs["DeviceProof(SealClaim)"], 3:B(32)}),
 "gen 0": ("SealClaim", [{1:B(32),2:B(32),3:0,4:1,5:XWING}, SIG]),
 "SealClaim without a generation": ("SealClaim", [{1:B(32),2:B(32),3:1,4:XWING}, SIG]),
 "RootChange of generation 1": ("RootChange", [{1:B(32),2:1}, rc_rest, SIG_SLH]),
 "RootChange with two signatures": ("RootChange", [rc_head, rc_rest, SIG, SIG_SLH]),
 "RootChange without a root device": ("RootChange", [rc_head, {3:P256}, SIG_SLH]),
 "RelayRefusal code 6": ("RelayRefusal", {0:11,1:B(32),2:6}),
 "Call enc 5251": ("Call", [{1:B(32),2:B(32),3:B(32),4:B(32),5:B(16),6:1,7:1,8:1,9:B(5251)}, SIG]),
 "PubContent with a stream key": ("PubContent", {1:16,2:B(10),4:P256}),
 "PubContent stream secret 31 bytes": ("PubContent", {1:16,2:B(10),4:B(31)}),
 "Checkpoint with 33 invitations": ("Checkpoint", [cp_head, {**cp_rest, 9:[B(32)]*33}, SIG]),
 "Checkpoint with empty invitations": ("Checkpoint", [cp_head, {**cp_rest, 9:[]}, SIG]),
 "Checkpoint with slot count 0": ("Checkpoint", [cp_head, {**cp_rest, 6:0}, SIG]),
 "Checkpoint with slot count 32769": ("Checkpoint", [cp_head, {**cp_rest, 6:32769}, SIG]),
 "Checkpoint without a table root": ("Checkpoint", [cp_head, {k:v for k,v in cp_rest.items() if k != 7}, SIG]),
 "Checkpoint with two changes": ("Checkpoint", [cp_head, {**cp_rest, 8:[1,B(40),2,B(40)]}, SIG]),
 "Checkpoint with an entry of 39 bytes": ("Checkpoint", [cp_head, {**cp_rest, 8:[1,B(39)]}, SIG]),
 "Checkpoint with a list of pages": ("Checkpoint", [cp_head, {**cp_rest, 7:[B(32)]*2}, SIG]),
 "Page of 5121 bytes": ("Page", {0:20,1:B(5121)}),
 "Empty page": ("Page", {0:20,1:B(0)}),
 "PageList of 8193 bytes": ("PageList", {0:21,1:B(8193)}),
 "PageList with an extension field": ("PageList", {0:21,1:B(64),300:0}),
 "Page with an extension field": ("Page", {0:20,1:B(64),300:0}),
 "Get page without an identifier": ("Get", {0:3,1:9}),
 "Checkpoint with a root device": ("Checkpoint", [cp_head, {**cp_rest, 10:B(32)}, SIG]),
 "JoinRequest without a request": ("JoinRequest", [{1:B(32),2:B(32),3:1,4:1}, SIG]),
 "RootChange with algorithm 16": ("RootChange", [rc_head, {3:[16,B(32)],4:B(32)}, SIG_SLH]),
 "Passport with unknown key algorithm": ("Passport", {**passport, 4:[5,B(32)]}),
 "Passport with an ML-DSA key of 1951 bytes": ("Passport", {**passport, 4:[4,B(1951)]}),
 "Passport with a Root signature": ("Passport", [passport, SIG]),
 "Passport with rights": ("Passport", {**passport, 5:B(1)}),
 "Passport with version 0": ("Passport", {**passport, 5:0}),
 "Passport with slot 0": ("Passport", {**passport, 3:0}),
 "RootChange naming an SLH root key": ("RootChange", [rc_head, {3:SLH,4:B(32)}, SIG_SLH]),
 "RootChange with algorithm 4 of 4096 bytes": ("RootChange", [rc_head, {3:[4,B(4096)],4:B(32)}, SIG_SLH]),
 "Auth with an SLH signature": ("Auth", {0:2,1:SIG_SLH}),
 "Auth with a signature of 3308 bytes": ("Auth", {0:2,1:B(3308)}),
 "BusKeys with an SLH first root key": ("BusKeys", {0:43,1:B(32),2:SLH,3:SLH,4:B(32)}),
 "IntroRequest enc 1479 bytes": ("IntroRequest", [{1:B(32),2:1,3:P256,4:1,5:B(1479)}, SIG]),
 "IntroAbort code 4": ("IntroAbort", {0:42,1:4}),
 "BusKeys with an extension field": ("BusKeys", {0:43,1:B(32),2:SLH,3:P256,4:B(32),300:0}),
 "KeyGrant without floor": ("KeyGrant", [{1:B(32),2:B(32),3:1,4:1,5:1,6:B(16),7:B(32),8:1,9:B(32)}, B(1168), SIG]),
}
for n,(rule,v) in cases.items():
    try: ok,_=validate(rule,v)
    except AssertionError: ok='encoder refused'
    print(f"{n:40} {'accepted' if ok is True else 'rejected' if ok is False else ok}")
import cbor2, subprocess, tempfile, os
def raw(rule, data):
    with tempfile.TemporaryDirectory() as d:
        sp=os.path.join(d,'s.cddl'); open(sp,'w').write(f"start = {rule}\n"+open(SCHEMA).read())
        ip=os.path.join(d,'i.cbor'); open(ip,'wb').write(data)
        r=subprocess.run(['cddl',sp,'validate',ip],capture_output=True,text=True)
        return r.returncode==0 and not [l for l in (r.stdout+r.stderr).splitlines() if 'Unused rule' not in l]
base={0:1,1:[1],2:B(16),3:B(32),4:1,5:1,6:B(32),7:1,8:B(32),9:B(32)}
for n,v in {"float in extension field":1.5,"negative int in extension":-1,"bool in extension":True,"2^53 in extension":2**53}.items():
    print(f"{n:40} {'accepted' if raw('Hello', cbor2.dumps({**base,300:v})) else 'rejected'}")
