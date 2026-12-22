/* SPDX-License-Identifier: MIT */
/*
 * Ingridge Kern R003.5 — Hardened Parallel Bit-Sequence & Spatial Stencil Core.
 * Remediations over R003:
 *   T1: Dynamic pthread threshold raised from 64 KiB to 4 MiB (configurable; eliminates 512 KiB-2 MiB valley).
 *       Explicit Fail-Closed -ENOMEM on workspace OOM (optional opt-in fallback_single_thread_on_oom; zero silent degradation).
 *   T2: K2 canonicalized to auto-vectorization-friendly clean C (87+ GB/s) with D6 scalar parity=0.
 *   T3: K3 pinned to single-source Linux 7.4.0 (c912c0c9) io_uring ABI (IORING_OP_LAST=65, IOSQE_VALID_MASK=0x7F).
 */
#ifndef ATG_BITSEQ_PIPE_R003_5_H
#define ATG_BITSEQ_PIPE_R003_5_H

#include <stddef.h>
#include <stdint.h>
#include "../abi/abi_constants_7_4_0_r003.h"

#define ATG_R003_OK               0
#define ATG_R003_EINVAL          -22
#define ATG_R003_ENOMEM          -12
#define ATG_R003_EACCES          -13
#define ATG_R003_EILSEQ          -84

#define ATG_R003_CHUNK_SIZE             65536u
#define ATG_R003_5_DEFAULT_PAR_THRESH   (4u * 1024u * 1024u) /* 4 MiB: eliminates dynamic pthread valley */
#define ATG_R003_MAX_LEN                (512ULL * 1024ULL * 1024ULL)
#define ATG_R003_MAX_THREADS            128u

#define ATG_UTF8_MODE_STRICT_RFC3629      0u
#define ATG_UTF8_MODE_AI_PATH_QUARANTINE  1u

#define ATG_SQE_OPCODE_LUT_SIZE   256u

struct atg_r003_alloc_ops {
    void *(*alloc_fn)(size_t bytes, void *ctx);
    void  (*free_fn)(void *ptr, void *ctx);
    void  *ctx;
};

struct atg_r003_exec_opts {
    uint32_t mode;
    uint32_t max_threads;
    uint32_t force_scalar;
    uint32_t verify_lut_integrity;
    size_t   parallel_threshold_bytes;      /* 0 => default ATG_R003_5_DEFAULT_PAR_THRESH (4 MiB) */
    uint32_t fallback_single_thread_on_oom; /* 0 (default): strict Fail-Closed -ENOMEM; 1: explicit opt-in */
    const struct atg_r003_alloc_ops *alloc_ops;
    uint64_t *out_threads_spawned;
    uint64_t *out_oom_fallback_used;
};

struct atg_sqe_op_rule {
    uint32_t allowed_op_flags;
    uint8_t  allowed_sqe_flags;
    uint8_t  valid_opcode;
    uint16_t flags_meta; /* bit 0: forbid IOSQE_IO_LINK | IOSQE_IO_HARDLINK together */
};

extern const uint8_t ATG_K1_BYTE1_HI[16];
extern const uint8_t ATG_K1_BYTE1_LO[16];
extern const uint8_t ATG_K1_BYTE2_HI[16];
extern const struct atg_sqe_op_rule ATG_K3_OPCODE_LUT[ATG_SQE_OPCODE_LUT_SIZE];

uint64_t atg_r003_compute_tables_fnv1a(const uint8_t b1_hi[16],
                                       const uint8_t b1_lo[16],
                                       const uint8_t b2_hi[16],
                                       const struct atg_sqe_op_rule k3_lut[ATG_SQE_OPCODE_LUT_SIZE]);
uint64_t atg_r003_golden_fnv1a(void);
int      atg_r003_verify_builtin_tables(void);
int      atg_r003_cpu_has_avx2(void);

/* K1 */
int atg_k1_validate_scalar(const uint8_t *buf, size_t len, uint32_t mode);
int atg_k1_validate_avx2(const uint8_t *buf, size_t len, uint32_t mode);
int atg_k1_validate_ex(const uint8_t *buf, size_t len, const struct atg_r003_exec_opts *opts);
int atg_k1_validate_with_tables(const uint8_t *buf, size_t len, uint32_t mode,
                                const uint8_t b1_hi[16], const uint8_t b1_lo[16],
                                const uint8_t b2_hi[16], uint64_t expected_fnv1a);

/* K2 (Canonicalized auto-vec clean C + strict scalar parity) */
int atg_k2_bitmap_quarantine_canon(const uint64_t * restrict subject,
                                   const uint64_t * restrict allowed_mask,
                                   const uint64_t * restrict forbidden_mask,
                                   size_t n_bits);
int atg_k2_bitmap_quarantine_scalar_strict(const uint64_t *subject,
                                           const uint64_t *allowed_mask,
                                           const uint64_t *forbidden_mask,
                                           size_t n_bits);
int atg_k2_bitmap_quarantine_ex(const uint64_t *subject,
                                const uint64_t *allowed_mask,
                                const uint64_t *forbidden_mask,
                                size_t n_bits,
                                uint32_t force_scalar);

/* K3 (7.4.0 io_uring ABI pinned: IORING_OP_LAST=65, IOSQE_VALID_MASK=0x7F) */
int atg_k3_batch_sqe_quarantine_scalar(const uint8_t *opcodes,
                                       const uint8_t *sqe_flags,
                                       const uint32_t *op_flags,
                                       size_t count);
int atg_k3_batch_sqe_quarantine_avx2(const uint8_t *opcodes,
                                     const uint8_t *sqe_flags,
                                     const uint32_t *op_flags,
                                     size_t count);
int atg_k3_batch_sqe_quarantine_ex(const uint8_t *opcodes,
                                   const uint8_t *sqe_flags,
                                   const uint32_t *op_flags,
                                   size_t count,
                                   uint32_t force_scalar);

#endif /* ATG_BITSEQ_PIPE_R003_5_H */
