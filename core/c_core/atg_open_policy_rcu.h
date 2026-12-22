/* SPDX-License-Identifier: MIT */
/*
 * Ingridge Kern R002.5 — Hardened Bounded-Reclaim Immutable RCU Policy Manager.
 * Features:
 *   - Zero 2-bank (epoch & 1) in-place reuse.
 *   - Zero heap allocations on the reader evaluation hot path.
 *   - Custom allocator hook (atg_alloc_ops) for D1 memory-ceiling flapping tests.
 *   - Bounded pending reclaim queue (max_pending_reclaim) with hysteresis Fail-Closed
 *     backpressure (-ENOMEM when saturated, keeping existing policy_epoch 100% intact).
 *   - Embedded policy_epoch + FNV-1a checksum invariant for D5 fault detection.
 */
#ifndef ATG_OPEN_POLICY_RCU_H
#define ATG_OPEN_POLICY_RCU_H

#include "atg_open_flags_core.h"

#ifndef __KERNEL__
#include <stddef.h>
#endif

#define ATG_POLICY_CHECKSUM_SALT   0xA5A55A5AF00DCAFEULL
#define ATG_MAX_USERSPACE_READERS  128u

struct atg_open_policy {
    u64 policy_epoch;
    u64 epoch_checksum; /* policy_epoch ^ deny_open_mask ^ deny_resolve_mask ^ SALT */
    u64 deny_open_mask;
    u64 deny_resolve_mask;
#ifdef __KERNEL__
    struct rcu_head rcu;
#else
    struct atg_open_policy *retired_next;
    u64 retire_snap[ATG_MAX_USERSPACE_READERS];
#endif
};

struct atg_policy_snapshot {
    u64 policy_epoch;
    u64 epoch_checksum;
    u64 deny_open_mask;
    u64 deny_resolve_mask;
    int integrity_error;
};

#ifndef __KERNEL__
struct atg_alloc_ops {
    void *(*alloc_fn)(size_t bytes, void *ctx);
    void  (*free_fn)(void *ptr, void *ctx);
    void  *ctx;
};

struct atg_policy_rcu_mgr;

struct atg_policy_rcu_mgr *atg_policy_mgr_create_ex(u64 initial_deny_open,
                                                    u64 initial_deny_resolve,
                                                    u32 max_pending_reclaim,
                                                    u32 hysteresis_resume_threshold,
                                                    const struct atg_alloc_ops *alloc_ops);

struct atg_policy_rcu_mgr *atg_policy_mgr_create(u64 initial_deny_open,
                                                 u64 initial_deny_resolve);

void atg_policy_mgr_destroy(struct atg_policy_rcu_mgr *mgr);

/*
 * Non-blocking bounded-reclaim publish:
 *   1. First drains any retired policies whose reader grace period has elapsed.
 *   2. If pending_reclaim >= max_pending_reclaim (or backpressure hysteresis active),
 *      returns IK_ENOMEM_NEG without touching current policy_epoch.
 *   3. Allocates new immutable policy via alloc_ops; if allocation fails, returns
 *      IK_ENOMEM_NEG with zero partial publication and zero leak.
 *   4. Atomically publishes new policy and enqueues old policy for grace-period reclaim.
 * Returns 0 on success (writing new epoch to *out_epoch if non-NULL), or negative errno.
 */
int atg_policy_mgr_publish_bounded(struct atg_policy_rcu_mgr *mgr,
                                   u64 deny_open_mask,
                                   u64 deny_resolve_mask,
                                   u64 *out_epoch);

/* Attempts to drain retired policies whose grace period has completed; returns count freed. */
u64 atg_policy_mgr_try_reclaim(struct atg_policy_rcu_mgr *mgr);

/* Reader enter/exit helpers (for D2 explicit reader-stall simulation) */
int atg_policy_mgr_reader_enter(struct atg_policy_rcu_mgr *mgr,
                                u32 reader_id,
                                struct atg_policy_snapshot *out);
void atg_policy_mgr_reader_exit(struct atg_policy_rcu_mgr *mgr, u32 reader_id);

/* Combined zero-alloc hot-path reader snapshot + Compose_V2 evaluation */
int atg_policy_mgr_eval_open_flags(struct atg_policy_rcu_mgr *mgr,
                                   u32 reader_id,
                                   const struct atg_open_how *how,
                                   struct atg_open_flags_out *out,
                                   u64 *out_epoch);

int atg_policy_mgr_read_snapshot(struct atg_policy_rcu_mgr *mgr,
                                 u32 reader_id,
                                 struct atg_policy_snapshot *out);

u64 atg_policy_mgr_current_epoch(const struct atg_policy_rcu_mgr *mgr);
u64 atg_policy_mgr_live_allocations(const struct atg_policy_rcu_mgr *mgr);
u64 atg_policy_mgr_pending_reclaim(const struct atg_policy_rcu_mgr *mgr);
u64 atg_policy_mgr_total_reclaimed(const struct atg_policy_rcu_mgr *mgr);
u64 atg_policy_mgr_backpressure_rejects(const struct atg_policy_rcu_mgr *mgr);
#endif /* !__KERNEL__ */

#endif /* ATG_OPEN_POLICY_RCU_H */
