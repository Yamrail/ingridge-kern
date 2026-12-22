# Ingridge Kern DEPTH-001 — Technical Deepening, Verification & Benchmark Report

> **Work Order:** `YR-INGRIDGE-KERN-DEPTH-001` | **Governance:** `HOLD` / `HUMAN_ONLY`  
> **Primary Language:** English (Authoritative) | **Secondary Language:** Japanese (Companion)

## 1. Executive Summary (English — Authoritative)
Implemented the clean-room, zero-dependency, `#![forbid(unsafe_code)]` Rust crate `crates/atg-boundary-engine/` closing `IMP-001`–`IMP-004`, verified all 12 invariants (`VER-001`), all 10 adversarial scenarios (`VER-002`), 100,000-input seeded differential equivalence (`VER-003`), 11-dimension + `100x` disaster-burst benchmarks, and clean-room independent oracle verification (`VER-004`). Execution stops at the **`HOLD / HUMAN_ONLY`** release gate (no unapproved remote push).

- **Build & Static Analysis:** `rustc 1.100.1`, `cargo clippy --all-targets -- -D warnings` (`0` warnings), `cargo test --release` (`3/3` suites PASS).
- **Key Benchmark Measurements (i5-8250U WSL2, 2,000 raw samples, 0 outlier removal):**
  - Single-op piped latency: `mean = 0.787 ± 0.037 ns (95% CI)`, `p50 = 1.0 ns`, `p95 = 1.0 ns`, `p99 = 3.0 ns`, `p99.9 = 10.0 ns`.
  - Branchy vs Piped Crossover: `1.77x` at `N=1` up to **`13.02x`** at `N=16,384` (`5.938 ns` -> `0.456 ns`); **honest loss disclosure (`CE-DEPTH-01`):** manual 4-way unrolled ILP (`0.959 ns`) underperformed the tight piped loop across all 7 batch sizes.
  - Verification Overhead & Failure Detection: SHA-256 `EvidenceVerifier` `p50 = 1.70 µs`; 1-bit tamper detection `p50 = 1.70 µs`, `p99 = 1.80 µs`; 50-record WAL crash recovery `p50 = 24.50 µs`, `p99 = 54.30 µs`.
  - Concurrency Scaling (`1T -> 2T -> 4T -> 8T`): `156.1M -> 258.8M -> 417.5M -> 469.5M ops/s` (`CE-DEPTH-02`: 4T->8T SMT saturation at `+12.4%`).
  - Disaster Burst (`1x -> 10x -> 50x -> 100x`, `queue_max=32`): `3,168/3,200` arrivals held via backpressure at `100x` with **`0` skipped verifications**.
  - Memory / CPU: `VmRSS = 2,620 KB`, `Max RSS = 2,476 KB`, `CPU = 53%`.
- **Independent Verification (`VER-004`):** Clean-room Python oracle (`0` shared Rust code) verified `0.0` stat drift on all 2,000 raw samples and validated all 11 `evidence_schema` fields across `hf_evidence_dataset/evidence_records.jsonl`.
- **Preserved `UNKNOWN`:** Physical bare-metal PMU / K1 FPU crossover and prior 6 `EXPLICIT_UNKNOWN` items remain unpromoted.

## 2. 日本語サマリー（副次）
ゼロ依存・`#![forbid(unsafe_code)]` の純 Rust クレート `atg-boundary-engine` を実装し、`IMP-001`〜`IMP-004`、`VER-001`〜`VER-004`（全 10 敵対シナリオ・10 万件シード差分・独立 Python オラクル検証）、11 軸＋100x 災害バーストベンチマーク（生標本 2,000 件・95% 信頼区間・悪化領域 `CE-DEPTH-01`/`02` 開示）および 11 項目 `evidence_schema` JSONL を完遂しました。公開承認の `HUMAN_ONLY` 原則に従い、全成果物を `DEPTH_001_SHA256SUMS.txt` で封印して **`HOLD`（`HUMAN_ONLY`）** で停止します。
