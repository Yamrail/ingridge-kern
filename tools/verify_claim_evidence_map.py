#!/usr/bin/env python3
import os
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESPECT_EN = 'Ingridge Kern holds the deepest respect for Linus Torvalds and the upstream kernel maintainers who built and continue to safeguard one of the finest pieces of systems engineering ever created for human computing. This project does not compete with, disparage, or seek to outperform the upstream kernel. Because general-purpose kernel paths naturally contain extensive branching surfaces that AI agents can probe and exploit in unintended ways, this layer simply replaces selected boundaries with deterministic, common-index piping. It is not a kernel intended for general human use; it is a specialized kernel layer strictly scoped for AI execution.'
RESPECT_JA = 'Ingridge Kern は、この卓越したカーネルを生み出し、今なお堅守し続けている リーナス・トーバルズ氏および上流メンテナーの皆様への最大限の敬意を前提と しています。本家カーネルと優劣や速度を競う意図は一切ありません。人間が扱う 汎用カーネルとして優れた設計であっても、AI エージェントに使わせるには探索・ 逸脱の遊び場となる分岐が多すぎるため、対象境界を決定論的な「共通添字配管」 へと置き換えたものです。これは人の使うカーネルではなく、AI が使うことのみを 想定したカーネル層です。'
for rel in ["staged_hf_mirror/README.md", "staged_github_primary/README.md", "staged_hf_mirror/CLAIMS_EVIDENCE_MAP.md"]:
    txt = open(os.path.join(BASE, *rel.split("/")), encoding="utf-8").read()
    assert RESPECT_EN in txt, f"Missing verbatim RESPECT_EN in {rel}"
    assert RESPECT_JA in txt, f"Missing verbatim RESPECT_JA in {rel}"
    assert "Lose Conditions" in txt, f"Missing Lose Conditions in {rel}"
    assert "EXPLICIT_UNKNOWN" in txt, f"Missing EXPLICIT_UNKNOWN in {rel}"
cm = open(os.path.join(BASE, "staged_hf_mirror", "CLAIMS_EVIDENCE_MAP.md"), encoding="utf-8").read()
for tok in ["Generator / Seed", "Oracle ID", "Known Counterexample", "EXPLICIT_UNKNOWN", "CCF-01"]:
    assert tok in cm, f"Missing anti-N-cases token {tok}"
print("G_DEPTH_002_03_CLAIMS_AND_RESPECT_NOTICE=PASS (verbatim EN+JA respect notice, Lose Conditions & anti-N-cases verified)")
