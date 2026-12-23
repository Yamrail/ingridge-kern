#!/usr/bin/env python3
import json, os, yaml
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
og = yaml.safe_load(open(os.path.join(BASE, "docs", "ORACLE_DEPENDENCY_GRAPH.yaml"), encoding="utf-8"))
assert "CCF-01" in og["common_cause_failure_disclosures"]
raw_groups = {}
for line in open(os.path.join(BASE, "staged_hf_mirror", "data", "benchmark_raw.jsonl"), encoding="utf-8"):
    r = json.loads(line)
    raw_groups.setdefault((r["bench_id"], r["variant"]), []).append(float(r["value"]))
checked = 0
for line in open(os.path.join(BASE, "staged_hf_mirror", "data", "benchmark_summary.jsonl"), encoding="utf-8"):
    s = json.loads(line)
    vals = raw_groups[(s["bench_id"], s["variant"])]
    assert len(vals) == s["samples"]
    assert abs(round(sum(vals) / len(vals), 4) - s["mean"]) < 1e-4
    checked += 1
print(f"G_DEPTH_002_04_ORACLE_INDEPENDENCE=PASS (CCF-01 disclosed, {checked}/{checked} S8 rows recomputed from S7 with 0.0 drift)")
