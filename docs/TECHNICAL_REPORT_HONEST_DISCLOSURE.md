# Ingridge Kern — Technical Report & Honest Disclosure (v0.1.0-pre)

> **Governance Status:** `HOLD` | **Human Gate:** `HUMAN_ONLY` | **Primary Language:** English (Authoritative) / Japanese (Secondary)

## 1. Positioning & Non-Competitive Stance
Ingridge Kern is an AI-specific containment and deterministic piping appliance layer operating as complementary Defense in Depth alongside upstream Linux kernels. It does not compete with or replace general-purpose kernel subsystems.

## 2. Assurance Label Separation
Every claim in this repository is tagged with one of four mutually exclusive labels:
- **`LIVE_OBSERVED_PASS`:** Directly measured on a live native x86_64 or ARM64 QEMU VM kernel (`R002.5 v3` exact conservation `40,000 == 40,000`, 4T SMP `lost_updates=0`, paused-consumer flood `18,155` drops, monotonic latch `36,310`; `R004` conservation `40,000 == 40,000`, 4T SMP `60,000 == 60,000`, flood `31,809` drops, latch `83,618`; post-ftrace KUnit `4,194,309/4,194,309` states `0` mismatches).
- **`OFFLINE_VALIDATOR_PASS`:** Offline measurement fault-injection validator rejecting `5/5` corrupted telemetry inputs (`false_pass_under_injected_fault = 0`).
- **`SIMULATED_PASS`:** `os_integration/harnesses/verify_degradation_and_isolation.py` (`CrossZoneSimulator`) holding `Evidence=DROPPED / OS=DEGRADED / Zone 1=ENFORCED` across post-flood events. **Cannot authorize live production readiness.**
- **`EXPLICIT_UNKNOWN`:** Unverified regions preserved without substitution (Section 5).

## 3. Losing Conditions & Architectural Limits
- **Sequential Wins (W1 / P1 / K6):** On small payloads and short sequential paths, scalar/sequential implementations outperform SIMD or threaded pipelines.
- **Dynamic `pthread` Valley of Death:** Short-lived dynamic thread spawning incurs severe synchronization/scheduling overhead compared to static bounded worker pools.
- **L1d Cache Footprint:** Lookup tables and per-CPU statistics consume L1d cache budget and must remain strictly bounded.

## 4. Self-Discovered Defects & Counterexample History
- **R002 `ACC_MODE(3)==6` Discrepancy:** Differential testing caught `53,760` mismatches (including `5,376` Fail-Open transitions) against live `build_open_flags()`; fixed and verified at `0 / 4,194,309` mismatches (including post-ftrace KUnit `S92-07`).
- **`CE-07` (`R003.5` Placeholder):** Early placeholder `opcode=0, sqe_flags=0` was caught and replaced with real `BPF_CORE_READ` on `tracepoint/io_uring/io_uring_submit_req`.
- **`CE-91-01` (`R002.5` Silent Ringbuf Drop):** Sieve Addendum 001 caught that `R002.5 v2` silently returned `0` on `bpf_ringbuf_reserve()` failure; remediated in `R002.5 v3` (`ik_r002_5_stats`) and closed with live drop evidence (`18,155` drops, `36,310` cumulative latch).
- **`CE-91-02` (`S91-08` Duplicate Attach):** Reclassified under `CCF-11` / `S91-16` as a **verification-spec overconstraint** (Linux BPF LSM trampolines permit multi-link attachment); addressed operationally via `tools/ik_ebpf_single_instance_guard.c` (`T1`–`T4` PASS).

## 5. Six Preserved `EXPLICIT_UNKNOWN` Items
1. `UNK-R007-01` (`EXPLICIT_UNKNOWN_REQUIRES_BARE_METAL`)
2. `UNK-R007-04-OOM` (`EXPLICIT_UNKNOWN_REQUIRES_HOST_CGROUP_OOM_INJECTION`)
3. `UNK-R009_1-ARM64-TRAMPOLINE` (`EXPLICIT_UNKNOWN_REQUIRES_ARM64_NATIVE_740_EBPF_VM`)
4. `UNK-R009_1-LIVE-DAEMON-INGEST` (`EXPLICIT_UNKNOWN_REQUIRES_LIVE_ZONE3_DAEMON_WIRING`)
5. `UNK-R009_1-UNPROJECTED-OPENAT2` (`EXPLICIT_UNKNOWN_OUTSIDE_14BIT_PROJECTION`)
6. `UNK-R009_1-KERNEL-INTERNAL-SOCK` (`UNMONITORED_OUT_OF_SCOPE_EXPLICIT_UNKNOWN`)

---

## 6. 日本語サマリー（副次）
Ingridge Kern は上流汎用カーネルを補完する多層防御（Defense in Depth）の AI 隔離・決定論的パイピング層です。W1/P1/K6 での逐次優位・動的 `pthread` 死の谷・L1d 占有率といった負け条件、自己発見した反例履歴（R002 `53,760` 件 / `5,376` Fail-Open、`CE-07`、`CE-91-01` サイレント破棄、`CE-91-02` 仕様側過剰制約再分類）、保証区分（`LIVE_OBSERVED_PASS` / `OFFLINE_VALIDATOR_PASS` / `SIMULATED_PASS` / `EXPLICIT_UNKNOWN`）、および残余 6 件の `EXPLICIT_UNKNOWN`（`UNK-R007-01`, `UNK-R007-04-OOM`, `UNK-R009_1-ARM64-TRAMPOLINE`, `UNK-R009_1-LIVE-DAEMON-INGEST`, `UNK-R009_1-UNPROJECTED-OPENAT2`, `UNK-R009_1-KERNEL-INTERNAL-SOCK`）を隠さず開示しています。
