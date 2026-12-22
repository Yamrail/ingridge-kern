# Ingridge OS × Ingridge Kern Integration Architecture (R006)

- **Scope**: Integration specification connecting **Ingridge Kern** (deterministic containment piping layer) with **Ingridge OS** (`ingridge-gen-os` runtime, `ingridge-workbench` control plane, `Sieve` adversarial verifier, and `AtgreSQL` Fail-Closed evidence store).
- **Governance**: `HOLD` / `HUMAN_ONLY` — zero automated policy promotion; zero direct write path from In-Furnace or kernel space to Out-of-Furnace control planes.

---

## 1. Three-Zone Isolation Topology (Furnace / Quarantine / Out-of-Furnace)

```mermaid
flowchart LR
    subgraph Z1["Zone 1: In-Furnace (Untrusted AI / SLM Execution)"]
        AI["AI Agent / SLM Process"]
        RS["Safe Rust Gates (MIT, 0-dep, forbid unsafe)<br/>atg-open-flags / atg-bitseq-pipe / atg-cred-lsm-pipe"]
        IK["Ingridge Kern Deterministic Layer<br/>D1 openat2 / K1-K3 bitseq / S4 K4-K7 + RCU Snapshot"]
        AI --> RS
        RS --> IK
    end

    subgraph Z2["Zone 2: Quarantine & Observation Boundary (Unidirectional)"]
        SNAP["Read-Only Snapshot Pull Channel<br/>(Immutable Epoch + FNV-1a/SHA-256)"]
        QPIPE["Quarantine Submission Queue<br/>(Append-Only, Size/Rate Bounded)"]
        EBPF["CO-RE eBPF Shadow Telemetry (GPL-2.0-only)<br/>ringbuf + ringbuf_dropped_events"]
        IK -->|"Append-Only Proposal"| QPIPE
        IK -.->|"Best-Effort Shadow Events"| EBPF
        SNAP -->|"Read-Only Immutable Snapshot"| IK
    end

    subgraph Z3["Zone 3: Out-of-Furnace Control Plane (Trusted / Human-Gated)"]
        SIEVE["Sieve Adversarial Verifier"]
        WB["ingridge-workbench Control Plane"]
        DB["AtgreSQL Fail-Closed Evidence Store"]
        SIGN["Offline / HSM Policy Signer"]
        HG["HUMAN_ONLY Approval Gate (HOLD)"]

        QPIPE --> SIEVE
        EBPF --> DB
        SIEVE --> WB
        WB --> DB
        HG -->|"Explicit Human Sign-Off"| SIGN
        SIGN -->|"Signed Immutable Policy Epoch"| SNAP
    end
```

### Non-Bypassable Boundary Invariants (`G_R006_03`)
1. **No In-Furnace Write Path**: Zone 1 (AI processes, Safe Rust crates, and Ingridge Kern hot paths) holds **zero write capability**, credentials, or socket endpoints to `ingridge-workbench`, `AtgreSQL`, or the offline policy signer.
2. **No Kernel-Initiated Control-Plane Mutation**: Neither kernel-space hooks nor eBPF programs may mutate control-plane state or self-promote policies; eBPF telemetry is strictly read-only shadow observation (`0` forced mutations verified under 40,000 `prctl` flood).
3. **Unidirectional Data Flow**:
   - **Out-of-Furnace → In-Furnace**: Only cryptographically signed, FNV-1a/SHA-256 verified immutable policy snapshots (`struct atg_s4_policy` / LUTs) published via bounded RCU epoch swap.
   - **In-Furnace → Out-of-Furnace**: Only schema-validated, size-capped quarantine queue submissions (read by `Sieve` out-of-band) and best-effort eBPF shadow events.

---

## 2. License & Process Boundary Separation

| Component | Zone | License | Isolation Rule |
|---|---|---|---|
| `atg-open-flags`, `atg-bitseq-pipe`, `atg-cred-lsm-pipe` | Zone 1 | **MIT** | `0` external crates, `#![forbid(unsafe_code)]` public API; links no GPL code |
| `kunit_*`, `ebpf_*` shadow harnesses | Zone 2 | **GPL-2.0-only** | Strictly isolated kernel/eBPF boundary; communicates with Zone 3 only via ringbuf/BPF maps |
| `ingridge-gen-os` / `ingridge-workbench` / `AtgreSQL` | Zone 3 | Separate OS / Control-Plane Licensing | Communicates with Zone 1 strictly over versioned unidirectional IPC (`INGRIDGE_OS_IPC_CONTRACT.yaml`) |

---

## 3. ASI / Adversarial Agent Defense-in-Depth Mapping

Ingridge Kern is **never** claimed to stop a capable adversarial agent alone. Responsibilities are strictly partitioned:

| Threat Vector | Mitigated by Ingridge Kern (Arithmetic Closure) | Requires Outer Layers (VM / Crypto / Human) |
|---|---|---|
| High-entropy flag/bitmask probing, overlong UTF-8, `ACC_MODE`/reserved-bit smuggling | **Yes** — Fail-Closed O(1) LUTs & canonical bitmasks (`0` mismatches across `4.19M` + `10M` + `10M` fuzz) | ABI drift across future kernel versions requires pinned UAPI re-verification |
| Concurrent policy update TOCTOU / torn reads / OOM flapping | **Yes** — Immutable RCU snapshots (`88 B`), FNV-1a verify, `max_pending=64 / hysteresis=32`, strict `-ENOMEM` | Cross-architecture weak-memory verification (ARM64/RISC-V remains `EXPLICIT_UNKNOWN`) |
| Uncovered syscalls (`mount`, `unshare`, `clone3`, `ioctl`, `ptrace`, `bpf`) | **No** — Not covered by D1/K1–K3/S4 tables | **Yes** — Blocked by default-deny seccomp/allowlist (`SYSCALL_ALLOWLIST_PROFILE.yaml`) + microVM/hardware boundary |
| Side channels, microarchitectural leakage, covert exfiltration via allowed channels | **No** — Arithmetic gating does not eliminate hardware side channels | **Yes** — Dedicated hardware/microVM isolation, network egress air-gap, `Sieve` inspection |
| Social engineering, policy-approval manipulation, supply-chain tampering | **No** — Runtime gates enforce whatever policy is signed | **Yes** — Offline/HSM policy signing, `AtgreSQL` immutable evidence ledger, **`HUMAN_ONLY` (`HOLD`)** sign-off |

---

## 4. Correctness Assurance Problem (`R006_ADDENDUM_CORRECTNESS_ASSURANCE_001`)

Correctness established for an individual component does **not** transfer across trust boundaries:
- **Fundamental Invariant**: Correct operation of Zone 1 (`Ingridge Kern`) does not prove correctness of Zone 3 (`Ingridge OS`). Authorization by Zone 3 does not prove safety of Zone 1.
- **Non-Transferability**: `Kern PASS` never implies `OS PASS`; `OS PASS` never implies `Kern PASS`; `Sieve PASS` never implies complete system correctness; a valid signature never implies a safe policy; `HUMAN_ONLY` approval is an authority decision, never technical proof (`CA-05`).
- Full specification: [`CORRECTNESS_ASSURANCE_MODEL.yaml`](./CORRECTNESS_ASSURANCE_MODEL.yaml).

### 4.1 Independent Assurance Domains
- **`kern`**: Owns local fail-closed execution, ABI bitmask checks, and bounded RCU state integrity; cannot guarantee OS decisions, human authorization validity, or external evidence completeness.
- **`os`**: Owns policy custody, unidirectional IPC distribution, and evidence traceability; cannot guarantee kernel enforcement execution or lossless telemetry.
- **`sieve`**: Owns bounded state-space reachability, invariant checking (`INV-CA-001..008`), counterexample discovery, and `UNKNOWN` preservation; cannot guarantee correctness outside modeled scope or oracle validity.
- **`human`**: Owns final `HUMAN_ONLY` authorization and explicit risk acceptance for `EXPLICIT_UNKNOWN` regions; approval never substitutes for technical verification.

### 4.2 Assurance Dependency Graph & Common-Cause Failure Analysis
- All assurance claims must form a **directed acyclic graph** (`0` unsupported assurance cycles; see [`ASSURANCE_DEPENDENCY_GRAPH.md`](./ASSURANCE_DEPENDENCY_GRAPH.md)). Self-reported `PASS` from one domain cannot satisfy independent verification in another (`CA-01`).
- Shared dependencies (ABI extraction oracle `CCF-01`, bitmask interpretation `CCF-02`, x86_64 TSO toolchain lineage `CCF-03`, 256 KiB BPF ringbuf `CCF-04`, clock vs. epoch assumptions `CCF-05`) are cataloged and mitigated in [`COMMON_CAUSE_FAILURE_ANALYSIS.yaml`](./COMMON_CAUSE_FAILURE_ANALYSIS.yaml).

### 4.3 Cross-Boundary Failure Propagation, Safe Degradation & Recovery
- All 14 required cross-boundary failure scenarios (`FAIL-01`–`FAIL-14`, including Kern outage, OS outage, IPC replay/reorder, signature failure, epoch rollback, telemetry loss, Sieve outage, partial installation, and corrupted restore) are specified with detection mechanisms, bounded latencies, safe degraded states, evidence preservation, and explicit recovery authorization in [`FAILURE_DEGRADATION_RECOVERY.yaml`](./FAILURE_DEGRADATION_RECOVERY.yaml).
- **No Implicit Recovery**: Transition from `DEGRADED` or `FAILED` back to `READY` is strictly forbidden without explicit invariant re-verification (`INV-CA-008`).

### 4.4 Explicit Limits of Correctness Claims
- **Current Verdict**: `HOLD` (`integration_design_status: INCOMPLETE`, `correctness_assurance_status: UNVERIFIED`).
- Bounded Sieve exploration (`CROSS_BOUNDARY_STATE_SPACE.yaml`) verified `0` invariant violations across `34` reachable abstract states (`74` transitions) in the guarded model (versus all `8` invariants violated across `283` states in the naive model), while explicitly preserving `164,606` unmodeled states, runtime IPC code, bare-metal FPU curves, and weak-memory architectures as `EXPLICIT_UNKNOWN`.
