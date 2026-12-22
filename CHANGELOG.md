# Changelog

## v0.1.0-pre (Staging — HOLD / HUMAN_ONLY)
- **R002.5:** Exhaustive 4,194,309-state differential `open_flags` verification (`ACC_MODE(3)==6`, fixing 53,760 discrepancies / 5,376 Fail-Open cases caught in R002).
- **R003.5 / R004:** Real CO-RE `io_uring` shadow telemetry (closing `CE-07`), S4 LSM shadow telemetry (`CAP_LAST_CAP==40`, `AF_MAX==46`), and non-inline hook verification.
- **R006 / R007 / R008:** Ingridge Generation OS assurance model (`INV-CA-001..008`, `CCF-01..05`), `CrossZoneSimulator` degradation harness, and `memfd` IPC design.
- **R009:** Closed `UNK-R007-03` (ARM64 4-vCPU SMP `KCSAN_STRICT`) and `UNK-R007-04` (Two-VM `virtio-ro` + abrupt host `SIGKILL` recovery; host cgroup OOM-killer preserved as `EXPLICIT_UNKNOWN`).
- **R009.1 & Addenda 001–002:** Enabled `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS=y` on native x86_64 VM (resolving R004 `-EBUSY`), proved exact 3-oracle conservation (`40,000 == 40,000`) and 4T SMP zero lost updates (`60,000 == 60,000`), discovered `CE-91-01` (R002.5 missing drop counter) and reclassified `CE-91-02` as a verification-spec overconstraint (`CCF-11`), and verified `5/5` measurement fault injection rejection.
- **R009.2:** Closed `CE-91-01` in `R002.5 v3` (`ik_r002_5_stats`, live drop count `18,155`, monotonic latch `36,310`, exact `40,000 == 40,000` conservation, full 4,194,309-state post-ftrace KUnit PASS), added operational single-instance loader guard (`T1`–`T4` PASS), and closed `UNK-R007-02` for x86_64 native VM scope while preserving 6 `EXPLICIT_UNKNOWN` items.
