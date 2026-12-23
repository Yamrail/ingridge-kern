#!/usr/bin/env python3
import json, os, sys
DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "staged_hf_mirror", "data")
expected = ["state_space_dimensions", "state_space_receipts", "verification_vectors", "adversarial_probes",
            "counterexample_ledger", "oracle_validation", "benchmark_raw", "benchmark_summary", "explicit_unknown_register"]
total_rows = 0
for name in expected:
    fp = os.path.join(DATA, f"{name}.jsonl")
    assert os.path.isfile(fp), f"Missing {fp}"
    col_types, cnt = {}, 0
    for line in open(fp, encoding="utf-8"):
        obj = json.loads(line)
        cnt += 1
        for k, v in obj.items():
            t = type(v).__name__
            if k not in col_types: col_types[k] = t
            else: assert col_types[k] == t, f"CastError type drift in {name}.{k}: {col_types[k]} vs {t}"
    assert cnt > 0
    total_rows += cnt
print(f"G_DEPTH_002_01_SCHEMA_VALIDATOR=PASS (9/9 subsets, total_rows={total_rows}, cast_errors=0)")
