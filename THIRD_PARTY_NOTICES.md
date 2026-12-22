# Third-Party Notices

- **Upstream Linux Kernel Reference (Verification Metadata Only):** Differential KUnit and eBPF verification was performed against an unmodified disposable checkout pinned in `verification/R009_1_KERNEL_ARTIFACT_IDENTITY_LEDGER.yaml`. No upstream kernel source tree is bundled in this repository.
- **libbpf / bpftool:** Userspace tools in `tools/` dynamically link against system `libbpf` (`LGPL-2.1` / `BSD-2-Clause`) at build/runtime; `core/` has zero external dependencies.
