# Maintainer Note — Non-Competitive Defense-in-Depth Stance

## English (Authoritative)
Ingridge Kern is an **AI-specific containment and deterministic piping appliance layer** designed strictly as complementary **Defense in Depth** alongside general-purpose upstream Linux kernels.

- We make **no claim of superiority or replacement** over upstream kernel subsystems.
- All eBPF hooks (`R002.5 v3`, `R003.5`, `R004`) are **non-invasive `SHADOW_ONLY` telemetry** that never alter kernel syscall return values or security policy enforcement.
- We explicitly publish our own losing conditions, self-discovered counterexamples, and 6 remaining `EXPLICIT_UNKNOWN` boundaries so maintainers and reviewers can independently audit or falsify every claim.

## 日本語（副次）
Ingridge Kern は上流汎用カーネルを置換・競合するものではなく、AI ワークロード向けの多層防御（Defense in Depth）および決定論的パイピング層として補完動作する設計です。全 eBPF フックは非侵襲な `SHADOW_ONLY` 観測に限定され、上流の挙動を一切改変しません。
