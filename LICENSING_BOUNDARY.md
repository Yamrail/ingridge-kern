# Licensing Boundary — Ingridge Kern

Ingridge Kern enforces a strict, zero-contamination dual-isolated licensing boundary:

| Directory | SPDX License | Scope & Isolation Rule |
|---|---|---|
| `core/` | `MIT` | Clean-room C cores and `#![forbid(unsafe_code)]` Rust crates (`0` external crates, `0` GPL/AGPL code, `0` references to `harnesses/` or `tools/`). |
| `abi/` | `MIT` | Single-source ABI constant manifests (`yaml`, `h`, `rs`). |
| `harnesses/kunit/` & `harnesses/ebpf/` | `GPL-2.0-only` | Kernel-facing KUnit suites and CO-RE eBPF shadow telemetry harnesses. Strictly isolated; zero upstream kernel tree bundled. |
| `tools/` | `Apache-2.0` / `MIT` | Standalone userspace loader guard (`ik_ebpf_single_instance_guard.c`, `Apache-2.0`) and trigger helpers (`MIT`). Never imported by `core/`. |
| `docs/`, `os_integration/`, `verification/` | `MIT` / `Apache-2.0` | Documentation, Ingridge OS assurance contracts, and Sieve verification ledgers. |

## 日本語要約（副次）
`core/`（MIT クリーンルーム実装・外部クレート 0 件）と `harnesses/`（GPL-2.0-only カーネル向け KUnit / eBPF ハーネス）および `tools/`（ユーザー空間ローダ・トリガ）をディレクトリレベルで厳格隔離し、ライセンス混濁を 0 件に維持しています。
