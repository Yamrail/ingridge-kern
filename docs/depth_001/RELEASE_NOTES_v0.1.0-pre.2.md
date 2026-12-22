# Release Notes — Ingridge Kern `v0.1.0-pre.2` (`YR-INGRIDGE-KERN-DEPTH-001`)

> **Governance Status:** `HOLD` / `HUMAN_ONLY` (Pre-Release) | **Primary Language:** English (Authoritative) / Japanese (Secondary)

## 1. Highlights (English — Authoritative)
- **Clean-Room Rust Crate `core/crates/atg-boundary-engine/`** (`MIT`, `0` external crates, `#![forbid(unsafe_code)]`, `cargo clippy -D warnings` 0 warnings):
  - `IMP-001`: Total `BoundaryFsm` structurally forbidding `Unknown -> Pass`, unapproved `Hold -> Pass`, silent `Degraded -> Ready`, and `Zone2ShadowOnly -> Zone1Enforced` promotion.
  - `IMP-002`: Common-index branchless piped LUT vs branchy oracle (`13.02x` at `N=16,384`; `0` mismatches across `1,024` exhaustive + `100,000` seeded inputs; honest loss disclosure `CE-DEPTH-01` for manual 4-way ILP).
  - `IMP-003`: Zero-dependency FIPS 180-4 SHA-256 `EvidenceVerifier` separating `EvidenceRef` from `EvidenceBody`.
  - `IMP-004`: ABA-proof `VersionedEpoch`, idempotent `op_id`, `Timeout -> Hold`, 8-thread CAS race, quantized jitter guard band, and `fsync` + SHA-256 `WalJournal` crash recovery.
- **11-Dimension + `100x` Disaster Burst Benchmarks:** `2,000` raw samples (no outlier removal, 95% CI), `0` skipped verifications under `100x` burst, `CE-DEPTH-02` SMT saturation disclosed.
- **Independent Verification (`VER-004`):** Clean-room Python oracle (`verification/depth_001/independent_oracle_verifier.py`, `0` shared Rust code) confirmed `0.0` stat drift and validated all 11 `evidence_schema` fields.
- **Preserved `EXPLICIT_UNKNOWN`:** Bare-metal PMU / K1 FPU crossover and all 6 prior `EXPLICIT_UNKNOWN` items remain unpromoted.

## 2. 日本語サマリー（副次）
ゼロ依存・`#![forbid(unsafe_code)]` の純 Rust クレート `atg-boundary-engine`（`IMP-001`〜`IMP-004`）、全 12 不変条件＆10 敵対シナリオ＆10 万件差分検証、11 軸＋100x 災害バースト計測（生標本 2,000 件・悪化領域開示）、独立 Python オラクル検証、および 11 項目 `evidence_schema` JSONL を `v0.1.0-pre.2` として公開しました。
