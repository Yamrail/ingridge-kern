#!/usr/bin/env python3
import json, os
DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "staged_hf_mirror", "data")
cnt = 0
for line in open(os.path.join(DATA, "state_space_receipts.jsonl"), encoding="utf-8"):
    r = json.loads(line)
    assert r["verified_states"] + r["failed_states"] + r["unknown_states"] + r["excluded_states"] == r["total_states"]
    assert r["accounting_holds"] is True
    cnt += 1
print(f"G_DEPTH_002_02_STATE_SPACE_ACCOUNTING=PASS ({cnt}/{cnt} receipts satisfy invariant)")
