#!/usr/bin/env python3
import hashlib, os
WS = r"C:\Users\siden\workspace\remediation-r011"
def sha256(p): return hashlib.sha256(open(p, "rb").read()).hexdigest()
def chk(base, fname, esha, en):
    mp = os.path.join(base, fname)
    assert sha256(mp) == esha
    cnt = sum(1 for l in open(mp, encoding="utf-8") if l.strip() and sha256(os.path.join(base, *l.strip().split("  ", 1)[1].split("/"))) == l.strip().split("  ", 1)[0])
    assert cnt == en
chk(os.path.join(WS, "ingridge_kern_r009_2_ce91_01_remediation"), "R009_2_FINAL_SHA256SUMS.txt", "2af3b4c30b64770d44893014aa1d49aafe4abfdd5f04dd87d004df4e3a9d98ac", 14)
chk(os.path.join(WS, "ingridge_kern_r010_prepublish_staging"), "R010_FINAL_SHA256SUMS.txt", "f07cabce4e1f9bab6e9f70036fe71e170b45dea86fba0dbc6b8ed64d62ff477b", 149)
chk(os.path.join(WS, "ingridge_kern_r011_publish_staging"), "R011_PUBLISH_SHA256SUMS.txt", "f6d9b7634a31855122320b54bdbd9b0e51de52f5b0b17b76ed1d3e91ae472258", 15)
chk(os.path.join(WS, "ingridge_kern_depth_001"), "DEPTH_001_SHA256SUMS.txt", "f9932b2985b3b9a0c107244f33a8aee4f5a1e7d9eb41a1c37bf152cf560f0298", 18)
print("G_DEPTH_002_06_REPRODUCE_AND_IMMUTABILITY=PASS (R009.2=14/14, R010=149/149, R011=15/15, DEPTH-001=18/18 unchanged)")
