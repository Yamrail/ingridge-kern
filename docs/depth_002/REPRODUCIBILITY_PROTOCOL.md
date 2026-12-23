# Reproducibility Protocol — Ingridge Kern DEPTH-002 (English Primary / 日本語副次)

## English (Authoritative)
1. Verify all 9 JSONL subsets: `python3 tools/validate_dataset_schema.py`
2. Verify state-space accounting: `python3 tools/verify_state_space_accounting.py`
3. Verify claims, respect notice, lose conditions & anti-N-cases rule: `python3 tools/verify_claim_evidence_map.py`
4. Verify `CCF-01` disclosure & `S7 -> S8` independent recomputation: `python3 tools/verify_oracle_independence.py`
5. Verify mirror integrity & HF `configs:`: `python3 tools/verify_mirror_integrity.py`
6. Run falsification CLI self-test (positive, counterexample, mutated-oracle FAIL): `python3 tools/falsify_case.py --self-test`

## 日本語（副次）
上記 6 コマンドおよび `tools/reproduce_public_evidence.py` により、全 9 JSONL サブセット・状態空間会計・`S7->S8` 独立再計算・反証 CLI の 3 パターンを第三者がそのまま再現検証できます。
