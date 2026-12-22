# Threat Model — Ingridge Kern DEPTH-001 (English Primary / 日本語副次)

## Threats Addressed (`IMP-001`–`IMP-004`, `VER-002`)
1. **Illegal State Escalation (`Unknown -> Pass`, `Hold -> Pass`):** Blocked structurally in `BoundaryFsm::transition()`.
2. **TOCTOU & ABA Race Conditions:** Blocked by snapshot-pinned `VersionedEpoch { epoch, generation }` (monotonic generation prevents `A -> B -> A` aliasing).
3. **Evidence Substitution / 1-Bit Tamper / Replay / Scope Escape:** Blocked by clean-room FIPS 180-4 SHA-256 `EvidenceVerifier` separating `EvidenceRef` from `EvidenceBody`.
4. **Quantized Model Boundary Jitter:** Blocked by explicit `guard_band_milli` returning `HoldUncertaintyBand` instead of flipping `Deny <-> Allow`.
5. **Disaster Burst / Overload Verification Bypass:** Blocked by bounded `queue_max` backpressure returning `HoldBackpressureOverload` with `verifications_skipped == 0` up to `100x` burst load.
6. **Crash Torn-Tail Corruption:** Blocked by `fsync` + SHA-256 checksummed `WalJournal::recover()`.

## Residual Unverified Threats (`EXPLICIT_UNKNOWN`)
- Physical bare-metal side-channel / FPU timing (`UNK-R007-01`), live host cgroup OOM-killer (`UNK-R007-04-OOM`), ARM64 dynamic ftrace trampoline (`UNK-R009_1-ARM64-TRAMPOLINE`), live Zone 3 daemon ingestion (`UNK-R009_1-LIVE-DAEMON-INGEST`), unprojected 64-bit `openat2` flags (`UNK-R009_1-UNPROJECTED-OPENAT2`), and `sock_create_kern()` (`UNK-R009_1-KERNEL-INTERNAL-SOCK`).

## 日本語要約（副次）
不正状態遷移・TOCTOU/ABA 競合・証拠改ざん/差し替え/リプレイ・量子化境界揺らぎ・突発 100x 負荷時の検証省略・クラッシュ半端書込をコードレベルで封鎖し、未検証 6 領域は `EXPLICIT_UNKNOWN` として保全しています。
