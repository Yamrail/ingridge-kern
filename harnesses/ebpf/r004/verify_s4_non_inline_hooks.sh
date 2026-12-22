#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Ingridge Kern R004 — Pre-flight verification of non-inline LSM / BTF hooks on target VM
set -euo pipefail

echo "[R004] Checking BPF LSM availability and non-inline hook symbols..."
if [ -r /sys/kernel/security/lsm ]; then
  echo "Active LSMs: $(cat /sys/kernel/security/lsm)"
  grep -qw bpf /sys/kernel/security/lsm || echo "WARN: 'bpf' not in active LSM list (boot with lsm=...,bpf)"
fi

if [ -r /sys/kernel/btf/vmlinux ] && command -v bpftool >/dev/null 2>&1; then
  for sym in bpf_lsm_socket_create bpf_lsm_task_prctl security_socket_create security_task_prctl; do
    if bpftool btf dump file /sys/kernel/btf/vmlinux format raw | grep -q "FUNC '${sym}'"; then
      echo "OK   BTF FUNC found: ${sym}"
    else
      echo "MISS BTF FUNC missing: ${sym}"
    fi
  done
else
  echo "INFO: /sys/kernel/btf/vmlinux or bpftool not available in this environment (run on Antigravity VM)."
fi
