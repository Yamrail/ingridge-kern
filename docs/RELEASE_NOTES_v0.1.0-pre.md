# Release Notes — Ingridge Kern `v0.1.0-pre` (DRAFT — NOT PUBLISHED)

> **Status:** Local pre-publish draft (`HOLD` / `HUMAN_ONLY`). No GitHub release or Hugging Face upload has been executed.

## Highlights
- Clean-room MIT Rust crates (`core/crates/*`, `0` external crates, `#![forbid(unsafe_code)]` public API) and C cores (`core/c_core*`).
- Isolated GPL-2.0-only KUnit & CO-RE eBPF shadow telemetry harnesses (`harnesses/`), including `R002.5 v3` (`CE-91-01` remediated with per-CPU atomic drop accounting).
- Operational single-instance loader guard (`tools/ik_ebpf_single_instance_guard.c`, `T1`–`T4` verified).
- Complete Sieve verification ledgers (`verification/`) with explicit separation of `LIVE_OBSERVED_PASS`, `OFFLINE_VALIDATOR_PASS`, `SIMULATED_PASS`, and 6 preserved `EXPLICIT_UNKNOWN` items.
