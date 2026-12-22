#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Isolated kernel harness (strictly separated from MIT core/)
# SPDX-License-Identifier: MIT
# Ingridge Kern R002.5 — BTF & eBPF Compile/Load Verification Script (Antigravity VM)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VMLINUX_H="${SCRIPT_DIR}/vmlinux.h"
BPF_SRC="${SCRIPT_DIR}/atg_openat2_telemetry.bpf.c"
BPF_OBJ="${SCRIPT_DIR}/atg_openat2_telemetry.bpf.o"

echo "[1/4] Checking kernel BTF availability..."
if [[ ! -f /sys/kernel/btf/vmlinux ]]; then
  echo "ERROR: /sys/kernel/btf/vmlinux not found. Enable CONFIG_DEBUG_INFO_BTF=y." >&2
  exit 1
fi

echo "[2/4] Generating vmlinux.h via bpftool..."
bpftool btf dump file /sys/kernel/btf/vmlinux format c > "${VMLINUX_H}"

echo "[3/4] Compiling eBPF object (clang -target bpf)..."
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I"${SCRIPT_DIR}" -c "${BPF_SRC}" -o "${BPF_OBJ}"

echo "[4/4] Verifying BPF object via bpftool prog load (dry-run pin check)..."
PIN_PATH="/sys/fs/bpf/ingridge_kern_r002_5_openat2"
sudo rm -f "${PIN_PATH}"
sudo bpftool prog load "${BPF_OBJ}" "${PIN_PATH}"
sudo rm -f "${PIN_PATH}"
echo "OK: eBPF compilation and kernel verifier load passed (AG3 remediated)."
