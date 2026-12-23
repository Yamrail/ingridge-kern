# CLAIMS_EVIDENCE_MAP — Ingridge Kern (`v0.1.0-pre.3` Staged)

> **Governance Status:** `HOLD` | **Human Gate:** `HUMAN_ONLY` | **Primary Language:** English (Authoritative) / Japanese (Secondary)  
> **Anti-N-Cases Rule:** No claim closes on bare test counts; every row pins (1) deterministic generator/seed, (2) falsifiable vectors & `oracle_id`, and (3) explicit out-of-projection `EXPLICIT_UNKNOWN` boundary + Lose Conditions.

## Public Statement (v0.1.0-pre.3)

> We did not build Ingridge Kern to surpass Linux. We built it because operating AI safely requires new execution boundaries while respecting the great foundational engineering that already exists. Both the necessity and the safety of these boundaries remain open to ongoing empirical verification and falsification.

> **日本語（副次）:** 私たちはLinuxを超えるためにIngridge Kernを作ったのではありません。AIを安全に 運用するために、既存の偉大な技術資産を尊重しつつ、新たな実行境界が必要だと 考えたからです。その必要性も、安全性も、今後の実証と反証によって問い続けます。

## Respect & Scope Notice
Ingridge Kern holds the deepest respect for Linus Torvalds and the upstream kernel maintainers who built and continue to safeguard one of the finest pieces of systems engineering ever created for human computing. This project does not compete with, disparage, or seek to outperform the upstream kernel. Because general-purpose kernel paths naturally contain extensive branching surfaces that AI agents can probe and exploit in unintended ways, this layer simply replaces selected boundaries with deterministic, common-index piping. It is not a kernel intended for general human use; it is a specialized kernel layer strictly scoped for AI execution.

> **日本語（副次）:** Ingridge Kern は、この卓越したカーネルを生み出し、今なお堅守し続けている リーナス・トーバルズ氏および上流メンテナーの皆様への最大限の敬意を前提と しています。本家カーネルと優劣や速度を競う意図は一切ありません。人間が扱う 汎用カーネルとして優れた設計であっても、AI エージェントに使わせるには探索・ 逸脱の遊び場となる分岐が多すぎるため、対象境界を決定論的な「共通添字配管」 へと置き換えたものです。これは人の使うカーネルではなく、AI が使うことのみを 想定したカーネル層です。

## Claims-to-Evidence 1:1 Map
| Claim ID | Claim Statement | Primary Evidence | Deterministic Generator / Seed | Oracle ID & CCF Disclosure | Known Counterexample / Lose Condition | Out-of-Projection `EXPLICIT_UNKNOWN` |
|---|---|---|---|---|---|---|
| `CLM-01` | `R002.5 v3` 14-bit `open_flags` parity (`0` mismatches) | `data/verification_vectors.jsonl` (`V-R002_5-EXHAUSTIVE`) | Exhaustive 4,194,309 projection, LUT `0x837b3c9a1f2adb15` | `ORC-KUNIT-740` (`CCF-01` shared ABI disclosed in `ORACLE_DEPENDENCY_GRAPH.yaml`) | `CE-R002-ACC3` (53,760/5,376 Fail-Open fixed); W1 small-batch sequential win | `UNK-R009_1-UNPROJECTED-OPENAT2` |
| `CLM-02` | `R002.5 v3` & `R004` exact eBPF conservation (`40,000 == 40,000`) & flood drop accounting (`18,155` / `31,809`) | `data/benchmark_raw.jsonl` & `data/benchmark_summary.jsonl` | Native Linux 7.4.0 `-smp 4` VM `s92_vm_harness` / `sieve_vm_harness` | `ORC-R009_1-FI` & `ORC-R009_2-FI` (`5/5` faults rejected) | `CE-91-01` (v2 silent drop fixed in v3); `CE-91-02` (multi-link spec) | `UNK-R009_1-ARM64-TRAMPOLINE`, `UNK-R009_1-LIVE-DAEMON-INGEST`, `UNK-R009_1-KERNEL-INTERNAL-SOCK` |
| `CLM-03` | `atg-boundary-engine` FSM, ABA/TOCTOU, SHA-256 evidence & 100x burst (`0` skipped verifications) | `data/adversarial_probes.jsonl` (`P-D001-*`) & `data/benchmark_raw.jsonl` | `seed = 0x5952444550544831` (`1,024` + `100,000` differential) | `ORC-DEPTH001-PY` (clean-room Python, `0` shared Rust code) | `CE-DEPTH-01` (4-way ILP loss), `CE-DEPTH-02` (4T->8T SMT saturation), `CE-DEPTH-03` (`1.70 us` SHA-256 cost) | `UNK-DEPTH001-PMU-L1D`, `UNK-R007-01`, `UNK-R007-04-OOM` |
| `CLM-04` | `W1`/`P1`/`K3`/`K6` & `DEPTH-001` summary metrics have `0` floating summaries | `data/benchmark_raw.jsonl` (`2,756` rows) -> `data/benchmark_summary.jsonl` | `phaseA_bench.c` + `atg-depth-bench` (5 warmup, raw trials) | `ORC-DEPTH002-S7S8` (`0.0` recomputation drift) | **Lose Conditions:** P1 64B scalar vs AVX2 overhead; W1/P1/K6 sequential wins; dynamic `pthread` valley of death | `UNK-R007-01` (bare-metal FPU), `UNK-DEPTH001-EXT-HUMAN-AUDIT` |
