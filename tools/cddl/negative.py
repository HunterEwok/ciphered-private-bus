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
 "Passport, 129 permits": ("Passport", [pp_head, {**pp_rest, 7: [[B(16),B(8),B(8)]]*129}, SIG]),
 "Get root change with device": ("Get", {0:3,1:3,2:B(16)}),
 "Get passport by number 0": ("Get", {0:3,1:5,3:0}),
 "Command lossy from the target with credit": ("Command", {1:1,3:1,4:2,5:5}),
 "Command ordered from the target without credit": ("Command", {1:1,3:2,4:1}),
 "Command with one mode": ("Command", {1:1,3:1}),
 "Refusal code 1 with nonce": ("Refusal", {0:28,1:B(32),2:B(16),3:B(16),4:B(32),5:1,7:B(16)}),
 "Hello version 0": ("Hello", {0:1,1:[0],2:B(16),3:B(32),4:1,5:1,6:B(16),7:1}),
 "Hello version 65536": ("Hello", {0:1,1:[65536],2:B(16),3:B(32),4:1,5:1,6:B(16),7:1}),
 "Hello without the streams field": ("Hello", {0:1,1:[1],2:B(16),3:B(32),4:1,5:1,6:B(16)}),
 "LinkInit context 3": ("LinkInit", {0:14,1:3,2:XWING}),
 "IntroSealed with SLH signature": ("IntroSealed", {1:P256,2:"x",4:SIG_PQ}),
 "IntroSealed without signature": ("IntroSealed", {1:P256,2:"n"}),
 "Reply ct 18 bytes": ("Reply", {0:27,1:B(32),2:B(16),3:B(16),4:B(32),5:B(18)}),
 "Publication with SLH signature": ("Publication", [pub_header, B(100), SIG_PQ]),
 "Publication with chunk count 0": ("Publication", [{**pub_header, 10:0}, B(100), SIG]),
 "Unknown critical field 9 in Hello": ("Hello", {0:1,1:[1],2:B(16),3:B(32),4:1,5:1,6:B(16),7:1,9:0}),
 "Extension field 300 in Hello": ("Hello", {0:1,1:[1],2:B(16),3:B(32),4:1,5:1,6:B(16),7:1,300:0}),
 "HaltProof kind 6 with one sig": ("HaltProof", halt(6, rc_head, [SIG])),
 "DeviceProof claim with content hash": ("DeviceProof", {**plain_msgs["DeviceProof(SealClaim)"], 3:B(32)}),
 "gen 0": ("SealClaim", [{1:B(32),2:B(16),3:0,4:XWING}, SIG]),
 "RootChange of generation 1": ("RootChange", [{1:B(32),2:1}, rc_rest, SIG, SIG_PQ]),
 "RelayRefusal code 5": ("RelayRefusal", {0:11,1:B(32),2:5}),
 "Call enc 5251": ("Call", [{1:B(32),2:B(32),3:B(16),4:B(16),5:B(16),6:1,7:1,8:1,9:B(5251)}, SIG]),
 "PubContent stream key without secret": ("PubContent", {1:16,2:B(10),4:P256}),
 "PubContent stream secret 31 bytes": ("PubContent", {1:16,2:B(10),4:P256,5:B(31)}),
 "Checkpoint with 33 invitations": ("Checkpoint", [cp_head, {**cp_rest, 8:[B(32)]*33}, SIG]),
 "Checkpoint with empty invitations": ("Checkpoint", [cp_head, {**cp_rest, 8:[]}, SIG]),
 "Checkpoint with a relay list": ("Checkpoint", [cp_head, {**cp_rest, 9:[B(16)]}, SIG]),
 "JoinRequest without a request": ("JoinRequest", [{1:B(32),2:B(16),3:1,4:1}, SIG]),
 "RootChange with algorithm 16": ("RootChange", [rc_head, {3:[16,B(32)]}, SIG, SIG_PQ]),
 "Passport with unknown key algorithm": ("Passport", [pp_head, {**pp_rest, 4:[4,B(32)]}, SIG]),
 "IntroAbort code 5": ("IntroAbort", {0:42,1:5}),
 "KeyGrant without floor": ("KeyGrant", [{1:B(32),2:B(16),3:1,4:1,5:1,6:B(16),7:B(16),8:1,9:B(32)}, B(1168), SIG]),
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
base={0:1,1:[1],2:B(16),3:B(32),4:1,5:1,6:B(16),7:1}
for n,v in {"float in extension field":1.5,"negative int in extension":-1,"bool in extension":True,"2^53 in extension":2**53}.items():
    print(f"{n:40} {'accepted' if raw('Hello', cbor2.dumps({**base,300:v})) else 'rejected'}")
