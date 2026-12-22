# Assurance Dependency Graph & Cycle Audit (`CA-01` / `G_R006_04`)

* **Addendum ID**: `R006_ADDENDUM_CORRECTNESS_ASSURANCE_001`

* **Governance Status**: `HOLD` / `HUMAN_ONLY`

* **Unsupported Assurance Cycles Permitted**: `0` (Any unresolved cycle forces `HOLD`)

## 1. Prohibited Circular Assurance Pattern (Rejected)

In a naive integration, Ingridge OS treats Kern's self-reported `PASS` as proof of containment, while Kern treats OS's signed policy envelope as proof that the policy is safe and verified. That creates an **invalid assurance cycle**:

```
flowchart LR
    OS_BAD["Ingridge OS (Claims Safe Integration)"] -->|"Accepts self-reported PASS"| KERN_BAD["Ingridge Kern (Claims Valid Policy)"]
    KERN_BAD -->|"Accepts OS signature as safety proof"| OS_BAD

```

**Violation**: Violates `INV-CA-001` and `CA-01`. Neither domain independently verifies the claim it relies upon.

## 2. Directed Acyclic Assurance Dependency Graph (Required)

Every critical correctness claim must terminate in **independent, domain-local primary evidence** rather than another domain's self-reported `PASS`.

```
flowchart TB
    subgraph PRIMARY["Independent Primary Evidence Roots (No Outgoing Assurance Cycles)"]
        E_UAPI["Pinned 7.4.0 UAPI & Kernel Oracle (c912c0c9)<br/>(Verification Metadata Only)"]
        E_SAN["Sanitizer / SMP / Fuzz Receipts<br/>(KASAN 4.19M, ASan/UBSan, KCSAN_STRICT)"]
        E_IPC["Independent IPC Schema & Replay Tests<br/>(Malformed / Reordered / Duplicated Inputs)"]
        E_SIEVE_M["Bounded Sieve State-Space Model<br/>(INV-CA-001..008 Traces + UNKNOWN Ledger)"]
        E_CRYPTO["Offline / HSM Signature & SHA-256 Binding<br/>(Exact Artifact + Epoch + Config)"]
    end

    subgraph DOMAINS["Separated Assurance Domains (Non-Transferable Claims)"]
        D_KERN["Domain: Ingridge Kern<br/>Claim: Local Fail-Closed & RCU Integrity"]
        D_OS["Domain: Ingridge OS<br/>Claim: Policy Custody, Unidirectional IPC & Audit Trail"]
        D_SIEVE["Domain: Sieve<br/>Claim: Modeled Cross-Boundary Invariants Hold"]
        D_HUMAN["Domain: HUMAN_ONLY<br/>Claim: Authority Sign-Off & UNKNOWN Risk Acceptance"]
    end

    E_UAPI --> D_KERN
    E_SAN --> D_KERN
    E_IPC --> D_OS
    E_CRYPTO --> D_OS
    E_SIEVE_M --> D_SIEVE
    E_CRYPTO --> D_HUMAN

    D_KERN -.->|"Referenced (NOT promoted to OS PASS)"| D_SIEVE
    D_OS -.->|"Referenced (NOT promoted to Kern PASS)"| D_SIEVE
    D_SIEVE -.->|"Counterexamples & UNKNOWN Disclosed"| D_HUMAN

```

## 3. Cross-Component Assurance Dependency Table & Cycle Audit

| Dependency ID | Dependent Domain | Referenced Domain | What Is Referenced | Independent Verification Required (Breaks Cycle) | Cycle Status | 
| ----- | ----- | ----- | ----- | ----- | ----- | 
| `DEP-01` | `Kern` | `OS` | Signed policy snapshot + epoch `N+1` | Kern independently verifies Ed25519 signature, SHA-256, FNV-1a-64, monotonic epoch (`N+1 > N`), and 7.4.0 ABI bitmasks locally before RCU swap. | **ACYCLIC (Verified locally)** | 
| `DEP-02` | `OS` | `Kern` | Enforcement readiness claim | OS must **not** accept Kern self-reported `PASS`; OS requires independent KUnit/KASAN/KCSAN receipts plus bounded heartbeat & active-epoch echo check; missing telemetry degrades OS to `DEGRADED`. | **ACYCLIC (Degrades on missing evidence)** | 
| `DEP-03` | `OS` | `Sieve` | Integration verification receipt | OS binds Sieve receipt SHA-256 to exact artifact & config hashes; Sieve `PASS` is scoped strictly to modeled space and never suppresses `EXPLICIT_UNKNOWN`. | **ACYCLIC** | 
| `DEP-04` | `HUMAN_ONLY` | `Kern / OS / Sieve` | Technical evidence packets | Human approval is an **authority decision**, never technical proof (`CA-05`); approval token is cryptographically bound to exact artifact SHA-256, epoch, and config. | **ACYCLIC** | 
| `DEP-05` | `Kern` | `eBPF Telemetry` | Shadow observation stream | Kern containment **never** depends on eBPF ringbuf delivery (`INV-CA-003`); ringbuf drops degrade observability in Zone 3 only. | **ACYCLIC** | 

**Graph Audit Result**: `0` unsupported assurance cycles in the specified graph. Runtime implementation of `DEP-01` and `DEP-02` remains **UNVERIFIED / HOLD** until end-to-end integration tests execute in a native VM.