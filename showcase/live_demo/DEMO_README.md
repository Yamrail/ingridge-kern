# Ingridge Kern — Live Falsifiable Demo Showcase

> **Governance Status:** `HOLD` | **Human Gate:** `HUMAN_ONLY` | **Primary Language:** English (Authoritative) / Japanese (Secondary)

## 30-Second Quickstart (English)

Run the full live demo (~24 seconds, including Safe Rust 4,194,309-state parity, live Linux `memfd` seal + 288-bit tamper + `SIGKILL`, and native Linux `7.4.0` `-smp 4` QEMU VM with 3 simultaneous eBPF programs):
```powershell
python .\ingridge_kern_demo_showcase\run_demo.py --full
```
Or run the fast non-VM subset (~6 seconds, Act 0–Act 2 + Offline Validator):
```powershell
python .\ingridge_kern_demo_showcase\run_demo.py --quick
```
Then open `demo_showcase_dashboard.html` directly in any browser (100% offline, zero external CDN/JS/CSS/fonts; all numbers come exclusively from `live_demo_run_result.json`).

## Assurance Badge Legend (Strictly Separated)
- **`LIVE_OBSERVED`:** Directly measured by real binaries / kernels during this run (`Act 0`–`Act 4`).
- **`OFFLINE_VALIDATOR`:** Live execution of the 5-fault measurement injection validator (`5/5` rejected, `false_pass=0`).
- **`SIMULATED`:** `CrossZoneSimulator` contract state machine (`Evidence=DROPPED / OS=DEGRADED / Zone 1=ENFORCED`). Explicitly distinct from a live Zone 3 daemon.
- **`EXPLICIT_UNKNOWN`:** Six unverified boundaries (`UNK-R007-01`, `UNK-R007-04-OOM`, `UNK-R009_1-ARM64-TRAMPOLINE`, `UNK-R009_1-LIVE-DAEMON-INGEST`, `UNK-R009_1-UNPROJECTED-OPENAT2`, `UNK-R009_1-KERNEL-INTERNAL-SOCK`) preserved honestly without substitution.

---

## 30 秒クイックスタート（日本語・副次）
1 コマンド（`python .\ingridge_kern_demo_showcase\run_demo.py --full`、約 24 秒）で Act 0〜Act 5 を事前録画・ハードコード一切なしでライブ実演し、`demo_showcase_dashboard.html`（完全オフライン・外部 CDN 0 依存）を生成します。VM 起動を省く軽量確認は `--quick` を使用してください。すべての指標は `LIVE_OBSERVED` / `OFFLINE_VALIDATOR` / `SIMULATED` / `EXPLICIT_UNKNOWN` バッジで厳格分離しています。
