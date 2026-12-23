# Release Notes — Ingridge Kern `v0.1.0-pre.3` (`YR_INGRIDGE_KERN_DEPTH_002`)

## Public Statement (v0.1.0-pre.3)

> We did not build Ingridge Kern to surpass Linux. We built it because operating AI safely requires new execution boundaries while respecting the great foundational engineering that already exists. Both the necessity and the safety of these boundaries remain open to ongoing empirical verification and falsification.

> **日本語（副次）:** 私たちはLinuxを超えるためにIngridge Kernを作ったのではありません。AIを安全に 運用するために、既存の偉大な技術資産を尊重しつつ、新たな実行境界が必要だと 考えたからです。その必要性も、安全性も、今後の実証と反証によって問い続けます。


## Highlights (English — Authoritative)
- **MCAF-Grade 9-Subset Evidence Dataset (`2,828` total rows, `0` CastErrors):** `data/state_space_dimensions.jsonl` (`11`), `state_space_receipts.jsonl` (`4`), `verification_vectors.jsonl` (`10`), `adversarial_probes.jsonl` (`12`), `counterexample_ledger.jsonl` (`7`), `oracle_validation.jsonl` (`5`), `benchmark_raw.jsonl` (`2,756` raw trials across `W1`/`P1`/`K3`/`K6`/`DEPTH-001`/VM740), `benchmark_summary.jsonl` (`15` rows independently recomputed from raw, `0` floating summaries), and `explicit_unknown_register.jsonl` (`8`).
- **Interactive Falsification CLI (`tools/falsify_case.py`):** Third parties can run `python3 tools/falsify_case.py --self-test` or supply custom `--flags`/`--resolve`/`--sqe-op`/`--mutate-oracle` inputs to directly falsify `ACC_MODE(3)==6` and `io_uring` boundaries.
- **Explicit `CCF-01` & Honest Lose-Condition Disclosures:** Shared ABI constant origin (`CCF-01`) disclosed in `docs/depth_002/ORACLE_DEPENDENCY_GRAPH.yaml`; Lose Conditions (`W1`/`P1`/`K6` sequential wins, `CE-DEPTH-01`..`03`) and all **8 `EXPLICIT_UNKNOWN`** items preserved verbatim.
- **HF Dataset Viewer `SplitsNotFound` Resolved:** `configs:` explicitly declared for all 9 JSONL subsets with `license: other` (`LICENSING_BOUNDARY.md`).

## 日本語サマリー（副次）
MCAF 準拠の 9 JSONL サブセット（合計 `2,828` 行、`benchmark_raw.jsonl` `2,756` 行から `benchmark_summary.jsonl` 15 行を誤差 0.0 で独立再計算）、反証 CLI（`tools/falsify_case.py`）、`CCF-01`（ABI 定数共有）明記、第 3 案公開声明・敬意宣言・負け条件・8 件の `EXPLICIT_UNKNOWN` を `v0.1.0-pre.3` プレリリースとして公開しました。
