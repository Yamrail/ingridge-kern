# Ingridge Kern

> **Governance Status:** `HOLD` | **Human Gate:** `HUMAN_ONLY` | **Release Stage:** `v0.1.0-pre` (Pre-Publish Staging)  
> **Language:** English (Primary / Authoritative) | [日本語 (Japanese Companion)](README.ja.md)

**Ingridge Kern** is an AI-specific containment and deterministic piping appliance layer designed as complementary **Defense in Depth** alongside general-purpose upstream Linux kernels. It is non-competitive with upstream subsystems and keeps all eBPF telemetry hooks strictly **`SHADOW_ONLY`**.

## Key Verification Highlights (Assurance Labels Separated)
- **`LIVE_OBSERVED_PASS`:**
  - `R002.5 v3` (`openat2` shadow telemetry, `CE-91-01` closed): exact 3-oracle conservation `O1 = O2 = O3 = O5 = 40,000` (`0` residuals), 4-thread SMP `lost_updates = 0`, paused-consumer flood `dropped_delta = 18,155` with monotonic latch `36,310`, and full **4,194,309-state** post-ftrace KUnit differential parity (`0` mismatches).
  - `R003.5` (`io_uring` real CO-RE shadow telemetry, `CE-07` closed) & `R004` (S4 LSM `SHADOW_ONLY`, `EBUSY=0`): exact conservation `40,000 == 40,000`, 4-thread SMP `60,000 == 60,000`, paused-consumer flood `31,809` drops (latch `83,618`), and 3-program 4T composition (`10,000` ops, `0` errno drifts, `0` dmesg warnings).
  - Operational single-instance loader guard ([tools/ik_ebpf_single_instance_guard.c](tools/ik_ebpf_single_instance_guard.c)): `T1`–`T4` PASS (`T2` duplicate reject `exit=16`, `T4` `SIGKILL` stale-pin Fail-Closed `exit=17`).
- **`OFFLINE_VALIDATOR_PASS`:** `5/5` measurement fault-injection cases rejected (`false_pass_under_injected_fault = 0`).
- **`SIMULATED_PASS`:** `CrossZoneSimulator` ([os_integration/harnesses/verify_degradation_and_isolation.py](os_integration/harnesses/verify_degradation_and_isolation.py)) holds `Evidence=DROPPED / OS=DEGRADED / Zone 1=ENFORCED` with zero silent recovery (cannot authorize live production readiness).

## Honest Disclosure: Losing Conditions & Self-Discovered Counterexamples
- **Losing Conditions:** Sequential/scalar implementations win on small W1/P1/K6 workloads; dynamic `pthread` spawning suffers a synchronization valley of death; LUTs occupy bounded L1d cache budget.
- **Counterexample History:** R002 `ACC_MODE(3)==6` (`53,760` mismatches / `5,376` Fail-Open fixed), `CE-07` (`R003.5` placeholder fixed), `CE-91-01` (`R002.5` silent drop fixed in `v3`), and `CE-91-02` (`S91-08` duplicate-attach expectation reclassified as verification-spec overconstraint under `CCF-11`).
- **Six Preserved `EXPLICIT_UNKNOWN` Items** (see [docs/EXPLICIT_UNKNOWN_REGISTER.yaml](docs/EXPLICIT_UNKNOWN_REGISTER.yaml)):
  1. `UNK-R007-01` (`EXPLICIT_UNKNOWN_REQUIRES_BARE_METAL`)
  2. `UNK-R007-04-OOM` (`EXPLICIT_UNKNOWN_REQUIRES_HOST_CGROUP_OOM_INJECTION`)
  3. `UNK-R009_1-ARM64-TRAMPOLINE` (`EXPLICIT_UNKNOWN_REQUIRES_ARM64_NATIVE_740_EBPF_VM`)
  4. `UNK-R009_1-LIVE-DAEMON-INGEST` (`EXPLICIT_UNKNOWN_REQUIRES_LIVE_ZONE3_DAEMON_WIRING`)
  5. `UNK-R009_1-UNPROJECTED-OPENAT2` (`EXPLICIT_UNKNOWN_OUTSIDE_14BIT_PROJECTION`)
  6. `UNK-R009_1-KERNEL-INTERNAL-SOCK` (`UNMONITORED_OUT_OF_SCOPE_EXPLICIT_UNKNOWN`)


## Live Falsifiable Demo Showcase (`v0.1.0-pre.1` Staged Delta)
- **Runner & Offline Dashboard:** [showcase/live_demo/DEMO_README.md](showcase/live_demo/DEMO_README.md), [showcase/live_demo/run_demo.py](showcase/live_demo/run_demo.py), and [showcase/live_demo/demo_showcase_dashboard.html](showcase/live_demo/demo_showcase_dashboard.html) (zero external CDN; populated exclusively from `live_demo_run_result.json`).
- **Asset Bundle SHA-256 Registry:** [docs/ASSET_BUNDLE_SHA256_REGISTRY.yaml](docs/ASSET_BUNDLE_SHA256_REGISTRY.yaml) (`v2` historical `d90d7dd5...`, `v3` remediated `3fb9b1a6...`, `R003.5/R004 v2` `4e7d9648...`, `R008` handoff `f1d27bb8...`).


## Technical Depth & 11-Dimension Benchmark (`v0.1.0-pre.2` / `YR-INGRIDGE-KERN-DEPTH-001`)
- **Boundary Engine Crate:** [core/crates/atg-boundary-engine/src/lib.rs](core/crates/atg-boundary-engine/src/lib.rs) (`MIT`, `0` external crates, `#![forbid(unsafe_code)]`, `IMP-001`–`IMP-004`).
- **Specs & Threat Model:** [docs/depth_001/INVARIANTS.yaml](docs/depth_001/INVARIANTS.yaml), [docs/depth_001/STATE_TRANSITION_SPEC.yaml](docs/depth_001/STATE_TRANSITION_SPEC.yaml), [docs/depth_001/THREAT_MODEL.md](docs/depth_001/THREAT_MODEL.md), [docs/depth_001/COUNTEREXAMPLES.yaml](docs/depth_001/COUNTEREXAMPLES.yaml), [docs/depth_001/DEPTH_001_REPORT.md](docs/depth_001/DEPTH_001_REPORT.md).
- **Raw Benchmarks & Independent Oracle:** [verification/depth_001/benchmark_summary.json](verification/depth_001/benchmark_summary.json), [verification/depth_001/evidence_records.jsonl](verification/depth_001/evidence_records.jsonl), [verification/depth_001/independent_oracle_verifier.py](verification/depth_001/independent_oracle_verifier.py).

## Repository Layout & Licensing Boundary
See [LICENSING_BOUNDARY.md](LICENSING_BOUNDARY.md), [LICENSE-MIT](LICENSE-MIT), [LICENSE-GPL-2.0-only](LICENSE-GPL-2.0-only), [docs/TECHNICAL_REPORT_HONEST_DISCLOSURE.md](docs/TECHNICAL_REPORT_HONEST_DISCLOSURE.md), and [docs/MAINTAINER_NOTE.md](docs/MAINTAINER_NOTE.md).

---

## 日本語サマリー（副次）
**Ingridge Kern** は、上流汎用カーネルを補完する多層防御（Defense in Depth）の AI 隔離・決定論的パイピング層です（全 eBPF フックは `SHADOW_ONLY`、MIT クリーンルーム `core/` と GPL-2.0-only `harnesses/` を厳格隔離）。詳細は [README.ja.md](README.ja.md) および [docs/TECHNICAL_REPORT_HONEST_DISCLOSURE.md](docs/TECHNICAL_REPORT_HONEST_DISCLOSURE.md) を参照してください。残余 6 件の `EXPLICIT_UNKNOWN` は捏造・昇格せず維持しています。
