/* SPDX-License-Identifier: MIT */
/*
 * Ingridge Kern R002.5 — Hardened Bounded-Reclaim Immutable RCU Policy Manager (Userspace).
 * Zero 2-bank reuse, zero hot-path heap allocations, Fail-Closed -ENOMEM backpressure with
 * hysteresis, and custom allocator hook support for D1/D2 destructive testing.
 */
#ifndef __KERNEL__

#include "atg_open_policy_rcu.h"
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

struct atg_reader_slot {
    _Atomic uint64_t state; /* even = quiescent, odd = active reader critical section */
    uint8_t _pad[56];       /* 64B cache-line isolation preventing false sharing */
};

struct atg_policy_rcu_mgr {
    _Atomic(struct atg_open_policy *) current;
    pthread_mutex_t writer_lock;
    struct atg_alloc_ops alloc_ops;
    u32 max_pending_reclaim;
    u32 hysteresis_resume_threshold;
    int backpressure_latched;
    struct atg_open_policy *retired_head;
    _Atomic uint64_t live_allocations;
    _Atomic uint64_t pending_reclaim;
    _Atomic uint64_t total_reclaimed;
    _Atomic uint64_t backpressure_rejects;
    struct atg_reader_slot readers[ATG_MAX_USERSPACE_READERS];
};

static void *default_alloc(size_t n, void *ctx)
{
    (void)ctx;
    return malloc(n);
}

static void default_free(void *p, void *ctx)
{
    (void)ctx;
    free(p);
}

static inline u64 compute_policy_checksum(u64 epoch, u64 deny_open, u64 deny_resolve)
{
    return epoch ^ deny_open ^ deny_resolve ^ ATG_POLICY_CHECKSUM_SALT;
}

static int policy_grace_period_elapsed(struct atg_policy_rcu_mgr *mgr,
                                       const struct atg_open_policy *retired)
{
    uint32_t i;
    for (i = 0; i < ATG_MAX_USERSPACE_READERS; i++) {
        uint64_t s0 = retired->retire_snap[i];
        if ((s0 & 1ULL) == 0ULL)
            continue;
        if (atomic_load_explicit(&mgr->readers[i].state, memory_order_acquire) == s0)
            return 0; /* Reader i is still inside the same pre-retire critical section */
    }
    return 1;
}

/* Must be called with mgr->writer_lock held. */
static u64 drain_retired_locked(struct atg_policy_rcu_mgr *mgr)
{
    struct atg_open_policy **pp = &mgr->retired_head;
    u64 freed = 0;

    while (*pp != NULL) {
        struct atg_open_policy *node = *pp;
        if (policy_grace_period_elapsed(mgr, node)) {
            *pp = node->retired_next;
            mgr->alloc_ops.free_fn(node, mgr->alloc_ops.ctx);
            atomic_fetch_sub_explicit(&mgr->live_allocations, 1ULL, memory_order_relaxed);
            atomic_fetch_sub_explicit(&mgr->pending_reclaim, 1ULL, memory_order_release);
            atomic_fetch_add_explicit(&mgr->total_reclaimed, 1ULL, memory_order_release);
            freed++;
        } else {
            pp = &node->retired_next;
        }
    }

    if (mgr->backpressure_latched) {
        u64 pend = atomic_load_explicit(&mgr->pending_reclaim, memory_order_acquire);
        if (pend <= (u64)mgr->hysteresis_resume_threshold)
            mgr->backpressure_latched = 0;
    }
    return freed;
}

struct atg_policy_rcu_mgr *atg_policy_mgr_create_ex(u64 initial_deny_open,
                                                    u64 initial_deny_resolve,
                                                    u32 max_pending_reclaim,
                                                    u32 hysteresis_resume_threshold,
                                                    const struct atg_alloc_ops *alloc_ops)
{
    struct atg_policy_rcu_mgr *mgr;
    struct atg_open_policy *init_pol;
    struct atg_alloc_ops ops;
    uint32_t i;

    ops.alloc_fn = (alloc_ops && alloc_ops->alloc_fn) ? alloc_ops->alloc_fn : default_alloc;
    ops.free_fn  = (alloc_ops && alloc_ops->free_fn)  ? alloc_ops->free_fn  : default_free;
    ops.ctx      = alloc_ops ? alloc_ops->ctx : NULL;

    /* Manager struct itself uses standard calloc so quota allocator tracks policy generations cleanly */
    mgr = (struct atg_policy_rcu_mgr *)calloc(1u, sizeof(*mgr));
    if (!mgr)
        return NULL;
    if (pthread_mutex_init(&mgr->writer_lock, NULL) != 0) {
        free(mgr);
        return NULL;
    }

    mgr->alloc_ops = ops;
    mgr->max_pending_reclaim = (max_pending_reclaim > 0u) ? max_pending_reclaim : 64u;
    mgr->hysteresis_resume_threshold =
        (hysteresis_resume_threshold < mgr->max_pending_reclaim)
            ? hysteresis_resume_threshold
            : (mgr->max_pending_reclaim / 2u);
    mgr->backpressure_latched = 0;
    mgr->retired_head = NULL;

    init_pol = (struct atg_open_policy *)mgr->alloc_ops.alloc_fn(sizeof(*init_pol), mgr->alloc_ops.ctx);
    if (!init_pol) {
        pthread_mutex_destroy(&mgr->writer_lock);
        free(mgr);
        return NULL;
    }
    memset(init_pol, 0, sizeof(*init_pol));
    init_pol->policy_epoch = 1ULL;
    init_pol->deny_open_mask = initial_deny_open;
    init_pol->deny_resolve_mask = initial_deny_resolve;
    init_pol->epoch_checksum = compute_policy_checksum(1ULL, initial_deny_open, initial_deny_resolve);

    for (i = 0; i < ATG_MAX_USERSPACE_READERS; i++)
        atomic_init(&mgr->readers[i].state, 0ULL);

    atomic_init(&mgr->current, init_pol);
    atomic_init(&mgr->live_allocations, 1ULL);
    atomic_init(&mgr->pending_reclaim, 0ULL);
    atomic_init(&mgr->total_reclaimed, 0ULL);
    atomic_init(&mgr->backpressure_rejects, 0ULL);
    return mgr;
}

struct atg_policy_rcu_mgr *atg_policy_mgr_create(u64 initial_deny_open,
                                                 u64 initial_deny_resolve)
{
    return atg_policy_mgr_create_ex(initial_deny_open, initial_deny_resolve, 64u, 32u, NULL);
}

void atg_policy_mgr_destroy(struct atg_policy_rcu_mgr *mgr)
{
    struct atg_open_policy *cur;
    if (!mgr)
        return;
    pthread_mutex_lock(&mgr->writer_lock);
    cur = atomic_exchange_explicit(&mgr->current, NULL, memory_order_acq_rel);
    /* Drain all retired policies after callers have quiesced */
    while (mgr->retired_head != NULL) {
        if (drain_retired_locked(mgr) == 0ULL)
            sched_yield();
    }
    if (cur) {
        mgr->alloc_ops.free_fn(cur, mgr->alloc_ops.ctx);
        atomic_fetch_sub_explicit(&mgr->live_allocations, 1ULL, memory_order_relaxed);
        atomic_fetch_add_explicit(&mgr->total_reclaimed, 1ULL, memory_order_relaxed);
    }
    pthread_mutex_unlock(&mgr->writer_lock);
    pthread_mutex_destroy(&mgr->writer_lock);
    free(mgr);
}

u64 atg_policy_mgr_try_reclaim(struct atg_policy_rcu_mgr *mgr)
{
    u64 freed;
    if (!mgr)
        return 0ULL;
    pthread_mutex_lock(&mgr->writer_lock);
    freed = drain_retired_locked(mgr);
    pthread_mutex_unlock(&mgr->writer_lock);
    return freed;
}

int atg_policy_mgr_publish_bounded(struct atg_policy_rcu_mgr *mgr,
                                   u64 deny_open_mask,
                                   u64 deny_resolve_mask,
                                   u64 *out_epoch)
{
    struct atg_open_policy *old_pol;
    struct atg_open_policy *new_pol;
    uint64_t next_epoch;
    uint32_t i;

    if (!mgr)
        return IK_EINVAL_NEG;

    pthread_mutex_lock(&mgr->writer_lock);

    /* Step 1: opportunistically reclaim any expired generations */
    (void)drain_retired_locked(mgr);

    /* Step 2: Fail-Closed bounded backpressure with hysteresis */
    if (mgr->backpressure_latched ||
        atomic_load_explicit(&mgr->pending_reclaim, memory_order_acquire) >= (u64)mgr->max_pending_reclaim) {
        mgr->backpressure_latched = 1;
        atomic_fetch_add_explicit(&mgr->backpressure_rejects, 1ULL, memory_order_relaxed);
        pthread_mutex_unlock(&mgr->writer_lock);
        return IK_ENOMEM_NEG;
    }

    old_pol = atomic_load_explicit(&mgr->current, memory_order_relaxed);
    if (!old_pol) {
        pthread_mutex_unlock(&mgr->writer_lock);
        return IK_EINVAL_NEG;
    }

    /* Step 3: Allocate & fully initialize immutable new policy BEFORE touching current pointer */
    new_pol = (struct atg_open_policy *)mgr->alloc_ops.alloc_fn(sizeof(*new_pol), mgr->alloc_ops.ctx);
    if (!new_pol) {
        atomic_fetch_add_explicit(&mgr->backpressure_rejects, 1ULL, memory_order_relaxed);
        pthread_mutex_unlock(&mgr->writer_lock);
        return IK_ENOMEM_NEG; /* Existing policy_epoch remains 100% intact */
    }

    next_epoch = old_pol->policy_epoch + 1ULL;
    memset(new_pol, 0, sizeof(*new_pol));
    new_pol->policy_epoch = next_epoch;
    new_pol->deny_open_mask = deny_open_mask;
    new_pol->deny_resolve_mask = deny_resolve_mask;
    new_pol->epoch_checksum = compute_policy_checksum(next_epoch, deny_open_mask, deny_resolve_mask);

    atomic_fetch_add_explicit(&mgr->live_allocations, 1ULL, memory_order_relaxed);

    /* Step 4: Atomic release publication */
    atomic_store_explicit(&mgr->current, new_pol, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);

    /* Step 5: Snapshot active readers for old_pol and enqueue for non-blocking grace-period reclaim */
    for (i = 0; i < ATG_MAX_USERSPACE_READERS; i++)
        old_pol->retire_snap[i] = atomic_load_explicit(&mgr->readers[i].state, memory_order_acquire);

    old_pol->retired_next = mgr->retired_head;
    mgr->retired_head = old_pol;
    atomic_fetch_add_explicit(&mgr->pending_reclaim, 1ULL, memory_order_release);

    /* Immediately reclaim if no reader was active */
    (void)drain_retired_locked(mgr);

    if (out_epoch)
        *out_epoch = next_epoch;

    pthread_mutex_unlock(&mgr->writer_lock);
    return 0;
}

int atg_policy_mgr_reader_enter(struct atg_policy_rcu_mgr *mgr,
                                u32 reader_id,
                                struct atg_policy_snapshot *out)
{
    uint64_t s;
    struct atg_open_policy *pol;

    if (!mgr || !out || reader_id >= ATG_MAX_USERSPACE_READERS)
        return IK_EINVAL_NEG;

    s = atomic_load_explicit(&mgr->readers[reader_id].state, memory_order_relaxed);
    atomic_store_explicit(&mgr->readers[reader_id].state, s + 1ULL, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);

    pol = atomic_load_explicit(&mgr->current, memory_order_acquire);
    if (!pol) {
        atomic_store_explicit(&mgr->readers[reader_id].state, s + 2ULL, memory_order_release);
        return IK_EINVAL_NEG;
    }

    out->policy_epoch = pol->policy_epoch;
    out->epoch_checksum = pol->epoch_checksum;
    out->deny_open_mask = pol->deny_open_mask;
    out->deny_resolve_mask = pol->deny_resolve_mask;
    out->integrity_error =
        (out->policy_epoch == 0ULL ||
         compute_policy_checksum(out->policy_epoch, out->deny_open_mask, out->deny_resolve_mask) != out->epoch_checksum)
            ? 1 : 0;
    return 0;
}

void atg_policy_mgr_reader_exit(struct atg_policy_rcu_mgr *mgr, u32 reader_id)
{
    uint64_t s;
    if (!mgr || reader_id >= ATG_MAX_USERSPACE_READERS)
        return;
    s = atomic_load_explicit(&mgr->readers[reader_id].state, memory_order_relaxed);
    if ((s & 1ULL) != 0ULL)
        atomic_store_explicit(&mgr->readers[reader_id].state, s + 1ULL, memory_order_release);
}

int atg_policy_mgr_read_snapshot(struct atg_policy_rcu_mgr *mgr,
                                 u32 reader_id,
                                 struct atg_policy_snapshot *out)
{
    int rc = atg_policy_mgr_reader_enter(mgr, reader_id, out);
    if (rc == 0)
        atg_policy_mgr_reader_exit(mgr, reader_id);
    return rc;
}

int atg_policy_mgr_eval_open_flags(struct atg_policy_rcu_mgr *mgr,
                                   u32 reader_id,
                                   const struct atg_open_how *how,
                                   struct atg_open_flags_out *out,
                                   u64 *out_epoch)
{
    struct atg_policy_snapshot snap;
    int rc;

    if (!mgr || !how || !out)
        return IK_EINVAL_NEG;

    rc = atg_policy_mgr_read_snapshot(mgr, reader_id, &snap);
    if (rc != 0 || snap.integrity_error != 0)
        return IK_EINVAL_NEG;

    if (out_epoch)
        *out_epoch = snap.policy_epoch;

    /* Policy-level Fail-Closed deny masks */
    if ((how->flags & snap.deny_open_mask) != 0ULL ||
        (how->resolve & snap.deny_resolve_mask) != 0ULL)
        return IK_EINVAL_NEG;

    return atg_build_open_flags_v2(how, out);
}

u64 atg_policy_mgr_current_epoch(const struct atg_policy_rcu_mgr *mgr)
{
    struct atg_open_policy *pol;
    if (!mgr)
        return 0ULL;
    pol = atomic_load_explicit(&((struct atg_policy_rcu_mgr *)mgr)->current, memory_order_acquire);
    return pol ? pol->policy_epoch : 0ULL;
}

u64 atg_policy_mgr_live_allocations(const struct atg_policy_rcu_mgr *mgr)
{
    return mgr ? atomic_load_explicit(&((struct atg_policy_rcu_mgr *)mgr)->live_allocations, memory_order_acquire) : 0ULL;
}

u64 atg_policy_mgr_pending_reclaim(const struct atg_policy_rcu_mgr *mgr)
{
    return mgr ? atomic_load_explicit(&((struct atg_policy_rcu_mgr *)mgr)->pending_reclaim, memory_order_acquire) : 0ULL;
}

u64 atg_policy_mgr_total_reclaimed(const struct atg_policy_rcu_mgr *mgr)
{
    return mgr ? atomic_load_explicit(&((struct atg_policy_rcu_mgr *)mgr)->total_reclaimed, memory_order_acquire) : 0ULL;
}

u64 atg_policy_mgr_backpressure_rejects(const struct atg_policy_rcu_mgr *mgr)
{
    return mgr ? atomic_load_explicit(&((struct atg_policy_rcu_mgr *)mgr)->backpressure_rejects, memory_order_acquire) : 0ULL;
}

#endif /* !__KERNEL__ */
