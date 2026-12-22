/* SPDX-License-Identifier: MIT */
/*
 * Ingridge Kern R004 — S4 (Landlock / Commoncap / Net Socket) Deterministic Policy Pipe
 * Clean-room MIT implementation; single-source pinned to 7.4.0 (c912c0c9) ABI.
 * Zero hot-path heap allocations; immutable RCU-style epoch policy manager with
 * max_pending_reclaim=64 and hysteresis=32.
 */
#ifndef ATG_CRED_LSM_PIPE_R004_H
#define ATG_CRED_LSM_PIPE_R004_H

#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>
#include "../abi/abi_constants_7_4_0_r004.h"

#define ATG_S4_OK      0
#define ATG_S4_EAGAIN -11
#define ATG_S4_ENOMEM -12
#define ATG_S4_EACCES -13
#define ATG_S4_EINVAL -22

#define ATG_S4_MAX_PENDING_RECLAIM 64u
#define ATG_S4_HYSTERESIS_RESUME   32u
#define ATG_S4_MAX_READER_SLOTS    256u

/* Prctl op bit positions in prctl_allowed_ops_mask */
#define ATG_PRCTL_BIT_GET_KEEPCAPS     (1u << 0)
#define ATG_PRCTL_BIT_SET_KEEPCAPS     (1u << 1)
#define ATG_PRCTL_BIT_CAPBSET_READ     (1u << 2)
#define ATG_PRCTL_BIT_CAPBSET_DROP     (1u << 3)
#define ATG_PRCTL_BIT_GET_SECUREBITS   (1u << 4)
#define ATG_PRCTL_BIT_SET_SECUREBITS   (1u << 5)
#define ATG_PRCTL_BIT_SET_NO_NEW_PRIVS (1u << 6)
#define ATG_PRCTL_BIT_GET_NO_NEW_PRIVS (1u << 7)
#define ATG_PRCTL_BIT_CAP_AMBIENT      (1u << 8)

struct atg_s4_alloc_ops {
    void *(*alloc_fn)(size_t bytes, void *ctx);
    void  (*free_fn)(void *ptr, void *ctx);
    void  *ctx;
};

/* Immutable policy snapshot (64-byte aligned, fits in 2 cache lines = 128 B) */
struct atg_s4_policy {
    uint64_t epoch;
    uint64_t cap_allowed_mask;
    uint64_t cap_forbidden_mask;
    uint64_t af_allowed_mask;
    uint64_t so_opt_allowed_lo;
    uint64_t so_opt_allowed_hi;
    uint32_t prctl_allowed_ops_mask;
    uint32_t securebits_allowed_mask;
    uint32_t landlock_fs_allowed;
    uint32_t landlock_fs_forbidden;
    uint32_t sock_flags_allowed_mask;
    uint16_t sock_type_allowed_mask;
    uint8_t  landlock_net_allowed;
    uint8_t  landlock_net_forbidden;
    uint8_t  allow_new_privs;
    uint8_t  pad[7];
    uint64_t policy_fnv1a;
};

struct atg_s4_pending_node {
    struct atg_s4_policy *ptr;
    uint64_t retired_epoch;
};

struct atg_s4_rcu_mgr {
    _Atomic(struct atg_s4_policy *) active;
    _Atomic uint64_t current_epoch;
    _Atomic uint32_t pending_count;
    _Atomic uint32_t backpressure_latched;
    _Atomic uint64_t reader_epochs[ATG_S4_MAX_READER_SLOTS]; /* 0 = inactive */
    struct atg_s4_pending_node pending[ATG_S4_MAX_PENDING_RECLAIM];
    const struct atg_s4_alloc_ops *alloc_ops;
    uint64_t updates_accepted;
    uint64_t updates_rejected_backpressure;
    uint64_t updates_rejected_oom;
    uint64_t reclaimed_total;
};

/* Policy helpers & FNV-1a integrity */
uint64_t atg_s4_policy_fnv1a(const struct atg_s4_policy *pol);
void     atg_s4_policy_init_default(struct atg_s4_policy *pol, uint64_t epoch);
int      atg_s4_policy_verify(const struct atg_s4_policy *pol);

/* RCU Epoch Manager */
int  atg_s4_rcu_init(struct atg_s4_rcu_mgr *mgr, const struct atg_s4_policy *initial,
                     const struct atg_s4_alloc_ops *alloc_ops);
void atg_s4_rcu_destroy(struct atg_s4_rcu_mgr *mgr);
const struct atg_s4_policy *atg_s4_rcu_read_lock(struct atg_s4_rcu_mgr *mgr, uint32_t slot);
void atg_s4_rcu_read_unlock(struct atg_s4_rcu_mgr *mgr, uint32_t slot);
int  atg_s4_rcu_publish(struct atg_s4_rcu_mgr *mgr, const struct atg_s4_policy *next_pol);
uint32_t atg_s4_rcu_try_reclaim(struct atg_s4_rcu_mgr *mgr);

/* K4: Landlock Net Socket Mask Pipe */
int atg_s4_k4_landlock_net_batch(const struct atg_s4_policy *pol,
                                 const uint8_t *req_net_masks,
                                 const uint16_t *af_list,
                                 size_t count,
                                 uint32_t force_scalar,
                                 uint32_t verify_integrity);

/* K5: Commoncap + Prctl + Bprm Gate */
int atg_s4_k5_commoncap_prctl_batch(const struct atg_s4_policy *pol,
                                    const uint64_t *req_caps,
                                    const uint32_t *prctl_ops,
                                    const uint32_t *securebits,
                                    const uint8_t *new_privs_flags,
                                    size_t count,
                                    uint32_t force_scalar,
                                    uint32_t verify_integrity);

/* K6: Socket Create & Setsockopt Gate */
int atg_s4_k6_socket_gate_batch(const struct atg_s4_policy *pol,
                                const uint16_t *af_list,
                                const uint32_t *type_flags_list,
                                const uint32_t *sol_levels,
                                const uint32_t *optnames,
                                size_t count,
                                uint32_t force_scalar,
                                uint32_t verify_integrity);

/* K7: Landlock FS Access Mask Pipe (reuses K2 bitmap quarantine primitive) */
int atg_s4_k7_landlock_fs_batch(const struct atg_s4_policy *pol,
                                const uint32_t *req_fs_masks,
                                size_t count,
                                uint32_t force_scalar,
                                uint32_t verify_integrity);

/* Sequential Baseline S4_B0 (mirrors upstream multi-branch if/else chains) */
int atg_s4_b0_k4_sequential(const struct atg_s4_policy *pol, const uint8_t *req_net_masks, const uint16_t *af_list, size_t count);
int atg_s4_b0_k5_sequential(const struct atg_s4_policy *pol, const uint64_t *req_caps, const uint32_t *prctl_ops, const uint32_t *securebits, const uint8_t *new_privs_flags, size_t count);
int atg_s4_b0_k6_sequential(const struct atg_s4_policy *pol, const uint16_t *af_list, const uint32_t *type_flags_list, const uint32_t *sol_levels, const uint32_t *optnames, size_t count);
int atg_s4_b0_k7_sequential(const struct atg_s4_policy *pol, const uint32_t *req_fs_masks, size_t count);

#endif /* ATG_CRED_LSM_PIPE_R004_H */
