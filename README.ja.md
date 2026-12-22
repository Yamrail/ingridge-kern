# Ingridge Kern（日本語コンパニオン）

> **統治状態:** `HOLD` | **承認ゲート:** `HUMAN_ONLY` | **ステージ:** `v0.1.0-pre`（公開直前ローカルステージング）  
> **正本（英語）:** [README.md](README.md)

**Ingridge Kern** は、上流汎用カーネルと競合・置換するものではなく、AI ワークロード向けの多層防御（Defense in Depth）および決定論的パイピング層として補完動作する基盤です。全 eBPF フックは非侵襲な **`SHADOW_ONLY`** 観測に限定されています。

## 保証区分ごとの検証結果
- **`LIVE_OBSERVED_PASS`:**
  - `R002.5 v3`（`CE-91-01` 是正済）: 3 独立オラクル保存則 `O1 = O2 = O3 = O5 = 40,000`（残差 0）、4T SMP `lost_updates = 0`、停止コンシューマ洪水 `dropped_delta = 18,155`（累積単調ラッチ `36,310`）、ftrace 有効カーネルでの **4,194,309 全状態** KUnit 差分一致（不一致 0）。
  - `R003.5`（実 CO-RE、`CE-07` 是正済）および `R004`（S4 LSM `SHADOW_ONLY`, `EBUSY=0`）: 保存則 `40,000 == 40,000`、4T SMP `60,000 == 60,000`、洪水ドロップ `31,809`（ラッチ `83,618`）、3 本同時 4T 負荷 `10,000` ops（errno 乖離 0、dmesg 警告 0）。
  - 運用上の単一インスタンス排他ローダ（[tools/ik_ebpf_single_instance_guard.c](tools/ik_ebpf_single_instance_guard.c)）: `T1`〜`T4` 全 PASS（二重起動拒否 `exit=16`、`SIGKILL` 後残留ピン Fail-Closed `exit=17`）。
- **`OFFLINE_VALIDATOR_PASS`:** 5 種の計測障害注入すべてを拒否（偽 PASS 0）。
- **`SIMULATED_PASS`:** `CrossZoneSimulator`（[os_integration/harnesses/verify_degradation_and_isolation.py](os_integration/harnesses/verify_degradation_and_isolation.py)）が `Evidence=DROPPED / OS=DEGRADED / Zone 1=ENFORCED` を維持（実運用昇格の根拠には使用不可）。

## 正直開示（負け条件・自己反例・残余 6 件の `EXPLICIT_UNKNOWN`）
- **負け条件:** W1/P1/K6 小規模処理での逐次実装優位、動的 `pthread` 生成の死の谷、L1d キャッシュ占有率。
- **自己発見した反例履歴:** R002 `ACC_MODE(3)==6`（`53,760` 不一致 / `5,376` Fail-Open 是正済）、`CE-07`（プレースホルダ撤去）、`CE-91-01`（`R002.5` サイレント破棄を `v3` で是正）、`CE-91-02`（`S91-08` 二重アタッチ期待値を `CCF-11` で仕様側過剰制約と再分類）。
- **残余 6 件の `EXPLICIT_UNKNOWN`**（[docs/EXPLICIT_UNKNOWN_REGISTER.yaml](docs/EXPLICIT_UNKNOWN_REGISTER.yaml)）:
  1. `UNK-R007-01`（`EXPLICIT_UNKNOWN_REQUIRES_BARE_METAL`）
  2. `UNK-R007-04-OOM`（`EXPLICIT_UNKNOWN_REQUIRES_HOST_CGROUP_OOM_INJECTION`）
  3. `UNK-R009_1-ARM64-TRAMPOLINE`（`EXPLICIT_UNKNOWN_REQUIRES_ARM64_NATIVE_740_EBPF_VM`）
  4. `UNK-R009_1-LIVE-DAEMON-INGEST`（`EXPLICIT_UNKNOWN_REQUIRES_LIVE_ZONE3_DAEMON_WIRING`）
  5. `UNK-R009_1-UNPROJECTED-OPENAT2`（`EXPLICIT_UNKNOWN_OUTSIDE_14BIT_PROJECTION`）
  6. `UNK-R009_1-KERNEL-INTERNAL-SOCK`（`UNMONITORED_OUT_OF_SCOPE_EXPLICIT_UNKNOWN`）

ライセンス境界は [LICENSING_BOUNDARY.md](LICENSING_BOUNDARY.md)、技術開示は [docs/TECHNICAL_REPORT_HONEST_DISCLOSURE.md](docs/TECHNICAL_REPORT_HONEST_DISCLOSURE.md)、上流メンテナ向け注記は [docs/MAINTAINER_NOTE.md](docs/MAINTAINER_NOTE.md) を参照してください。
