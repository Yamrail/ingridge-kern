#!/usr/bin/env python3
import os, re, yaml
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HF = os.path.join(BASE, "staged_hf_mirror")
card = open(os.path.join(HF, "README.md"), encoding="utf-8").read()
fm = yaml.safe_load(re.match(r"^---\n(.*?)\n---\n", card, re.DOTALL).group(1))
assert fm["license"] == "other" and fm["license_name"] == "mit-and-gpl-2.0-only-isolated" and fm["license_link"] == "LICENSING_BOUNDARY.md"
assert fm["language"] == ["en", "ja"] and len(fm["configs"]) == 9
for c in fm["configs"]:
    assert os.path.isfile(os.path.join(HF, *c["data_files"][0]["path"].split("/")))
pii = [re.compile(r"[A-Za-z]:[/\\]Users[/\\]", re.I), re.compile(r"\bJUNK02\b"), re.compile(r"\bsiden\b", re.I), re.compile(r"gh[pousr]_[A-Za-z0-9]{25,}"), re.compile(r"hf_[A-Za-z0-9]{20,}")]
for r, _, fns in os.walk(HF):
    for fn in fns:
        assert fn not in ("vmlinux", "bzImage") and not fn.endswith(".bpf.o")
        t = open(os.path.join(r, fn), encoding="utf-8").read()
        for rx in pii:
            assert not rx.search(t), f"PII/secret hit in {fn}"
print("G_DEPTH_002_05_MIRROR_INTEGRITY=PASS (9/9 configs:, license: other, 0 PII/secrets/binaries)")
