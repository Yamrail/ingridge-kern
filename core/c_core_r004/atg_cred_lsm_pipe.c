/* SPDX-License-Identifier: MIT */
/*
 * Ingridge Kern R004 — S4 (Landlock / Commoncap / Net Socket) Deterministic Policy Pipe
 * Clean-room MIT implementation pinned to 7.4.0 (c912c0c9) ABI.
 */
#include "atg_cred_lsm_pipe.h"
#include <stdlib.h>
#include <string.h>

static inline void *s4_alloc(const struct atg_s4_alloc_ops *ops, size_t n) {
    if (ops && ops->alloc_fn) return ops->alloc_fn(n, ops->ctx);
    return malloc(n);
}

static inline void s4_free(const struct atg_s4_alloc_ops *ops, void *p) {
    if (!p) return;
    if (ops && ops->free_fn) { ops->free_fn(p, ops->ctx); return; }
    free(p);
}

/* FNV-1a 64-bit over canonical little-endian serialization of policy fields (excluding policy_fnv1a) */
static inline void fnv_mix_u64(uint64_t *h, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        *h ^= (v >> (i * 8)) & 0xFFu;
        *h *= 0x100000001b3ULL;
    }
}

uint64_t atg_s4_policy_fnv1a(const struct atg_s4_policy *pol) {
    if (!pol) return 0ULL;
    uint64_t h = 0xcbf29ce484222325ULL;
    fnv_mix_u64(&h, pol->epoch);
    fnv_mix_u64(&h, pol->cap_allowed_mask);
    fnv_mix_u64(&h, pol->cap_forbidden_mask);
    fnv_mix_u64(&h, pol->af_allowed_mask);
    fnv_mix_u64(&h, pol->so_opt_allowed_lo);
    fnv_mix_u64(&h, pol->so_opt_allowed_hi);
    fnv_mix_u64(&h, ((uint64_t)pol->prctl_allowed_ops_mask << 32) | pol->securebits_allowed_mask);
    fnv_mix_u64(&h, ((uint64_t)pol->landlock_fs_allowed << 32) | pol->landlock_fs_forbidden);
    fnv_mix_u64(&h, ((uint64_t)pol->sock_flags_allowed_mask << 32) |
                    ((uint64_t)pol->sock_type_allowed_mask << 16) |
                    ((uint64_t)pol->landlock_net_allowed << 8) |
                    (uint64_t)pol->landlock_net_forbidden);
    fnv_mix_u64(&h, (uint64_t)pol->allow_new_privs);
    return h;
}

void atg_s4_policy_init_default(struct atg_s4_policy *pol, uint64_t epoch) {
    if (!pol) return;
    memset(pol, 0, sizeof(*pol));
    pol->epoch = epoch;
    pol->cap_allowed_mask = 0x00000000000004FFULL & IK_CAP_VALID_MASK_64;
    pol->cap_forbidden_mask = (1ULL << 21) | (1ULL << 16); /* CAP_SYS_ADMIN | CAP_SYS_MODULE */
    pol->af_allowed_mask = (1ULL << IK_AF_UNIX) | (1ULL << IK_AF_INET) | (1ULL << IK_AF_INET6);
    pol->so_opt_allowed_lo = (1ULL << IK_SO_REUSEADDR) | (1ULL << IK_SO_KEEPALIVE) |
                             (1ULL << IK_SO_SNDBUF) | (1ULL << IK_SO_RCVBUF) |
                             (1ULL << IK_SO_REUSEPORT) | (1ULL << IK_SO_RCVTIMEO_OLD) |
                             (1ULL << IK_SO_SNDTIMEO_OLD) | (1ULL << IK_SO_ERROR) |
                             (1ULL << IK_SO_TYPE);
    pol->so_opt_allowed_hi = 0ULL;
    pol->prctl_allowed_ops_mask = ATG_PRCTL_BIT_GET_KEEPCAPS | ATG_PRCTL_BIT_CAPBSET_READ |
                                  ATG_PRCTL_BIT_GET_SECUREBITS | ATG_PRCTL_BIT_SET_NO_NEW_PRIVS |
                                  ATG_PRCTL_BIT_GET_NO_NEW_PRIVS;
    pol->securebits_allowed_mask = 0x3Fu;
    pol->landlock_fs_allowed = (uint32_t)(IK_LANDLOCK_ACCESS_FS_ALL & 0x00FFFU);
    pol->landlock_fs_forbidden = (1u << 12) | (1u << 13); /* forbid truncate/ioctl_dev */
    pol->sock_flags_allowed_mask = IK_SOCK_CLOEXEC | IK_SOCK_NONBLOCK;
    pol->sock_type_allowed_mask = (uint16_t)((1u << IK_SOCK_STREAM) | (1u << IK_SOCK_DGRAM));
    pol->landlock_net_allowed = (uint8_t)(IK_LANDLOCK_ACCESS_NET_BIND_TCP | IK_LANDLOCK_ACCESS_NET_CONNECT_TCP);
    pol->landlock_net_forbidden = (uint8_t)IK_LANDLOCK_ACCESS_NET_BIND_UDP;
    pol->allow_new_privs = 0u;
    pol->policy_fnv1a = atg_s4_policy_fnv1a(pol);
}

int atg_s4_policy_verify(const struct atg_s4_policy *pol) {
    if (!pol) return ATG_S4_EINVAL;
    if ((pol->cap_allowed_mask & ~IK_CAP_VALID_MASK_64) != 0ULL) return ATG_S4_EINVAL;
    if ((pol->landlock_net_allowed & ~(uint8_t)IK_LANDLOCK_ACCESS_NET_ALL) != 0u) return ATG_S4_EINVAL;
    if ((pol->landlock_fs_allowed & ~(uint32_t)IK_LANDLOCK_ACCESS_FS_ALL) != 0u) return ATG_S4_EINVAL;
    if (atg_s4_policy_fnv1a(pol) != pol->policy_fnv1a) return ATG_S4_EINVAL;
    return ATG_S4_OK;
}

/* ==================== RCU Epoch Manager (Zero Hot-Path Heap Alloc) ==================== */
int atg_s4_rcu_init(struct atg_s4_rcu_mgr *mgr, const struct atg_s4_policy *initial,
                    const struct atg_s4_alloc_ops *alloc_ops) {
    if (!mgr || !initial) return ATG_S4_EINVAL;
    if (atg_s4_policy_verify(initial) != ATG_S4_OK) return ATG_S4_EINVAL;
    memset(mgr, 0, sizeof(*mgr));
    mgr->alloc_ops = alloc_ops;
    struct atg_s4_policy *copy = (struct atg_s4_policy *)s4_alloc(alloc_ops, sizeof(*copy));
    if (!copy) return ATG_S4_ENOMEM;
    *copy = *initial;
    atomic_store_explicit(&mgr->active, copy, memory_order_release);
    atomic_store_explicit(&mgr->current_epoch, initial->epoch ? initial->epoch : 1ULL, memory_order_release);
    atomic_store_explicit(&mgr->pending_count, 0u, memory_order_release);
    atomic_store_explicit(&mgr->backpressure_latched, 0u, memory_order_release);
    for (uint32_t i = 0; i < ATG_S4_MAX_READER_SLOTS; i++)
        atomic_store_explicit(&mgr->reader_epochs[i], 0ULL, memory_order_relaxed);
    return ATG_S4_OK;
}

void atg_s4_rcu_destroy(struct atg_s4_rcu_mgr *mgr) {
    if (!mgr) return;
    struct atg_s4_policy *cur = atomic_exchange_explicit(&mgr->active, NULL, memory_order_acq_rel);
    s4_free(mgr->alloc_ops, cur);
    uint32_t pc = atomic_load_explicit(&mgr->pending_count, memory_order_acquire);
    for (uint32_t i = 0; i < pc && i < ATG_S4_MAX_PENDING_RECLAIM; i++) {
        s4_free(mgr->alloc_ops, mgr->pending[i].ptr);
        mgr->pending[i].ptr = NULL;
    }
    atomic_store_explicit(&mgr->pending_count, 0u, memory_order_release);
}

const struct atg_s4_policy *atg_s4_rcu_read_lock(struct atg_s4_rcu_mgr *mgr, uint32_t slot) {
    if (!mgr || slot >= ATG_S4_MAX_READER_SLOTS) return NULL;
    uint64_t ep = atomic_load_explicit(&mgr->current_epoch, memory_order_acquire);
    if (ep == 0ULL) ep = 1ULL;
    atomic_store_explicit(&mgr->reader_epochs[slot], ep, memory_order_seq_cst);
    return atomic_load_explicit(&mgr->active, memory_order_acquire);
}

void atg_s4_rcu_read_unlock(struct atg_s4_rcu_mgr *mgr, uint32_t slot) {
    if (!mgr || slot >= ATG_S4_MAX_READER_SLOTS) return;
    atomic_store_explicit(&mgr->reader_epochs[slot], 0ULL, memory_order_release);
}

uint32_t atg_s4_rcu_try_reclaim(struct atg_s4_rcu_mgr *mgr) {
    if (!mgr) return 0u;
    uint64_t min_active = UINT64_MAX;
    for (uint32_t i = 0; i < ATG_S4_MAX_READER_SLOTS; i++) {
        uint64_t re = atomic_load_explicit(&mgr->reader_epochs[i], memory_order_acquire);
        if (re != 0ULL && re < min_active) min_active = re;
    }
    uint32_t pc = atomic_load_explicit(&mgr->pending_count, memory_order_acquire);
    uint32_t write_idx = 0u;
    uint32_t freed = 0u;
    for (uint32_t i = 0; i < pc; i++) {
        if (mgr->pending[i].retired_epoch < min_active) {
            s4_free(mgr->alloc_ops, mgr->pending[i].ptr);
            mgr->pending[i].ptr = NULL;
            freed++;
            mgr->reclaimed_total++;
        } else {
            if (write_idx != i) mgr->pending[write_idx] = mgr->pending[i];
            write_idx++;
        }
    }
    atomic_store_explicit(&mgr->pending_count, write_idx, memory_order_release);
    if (write_idx <= ATG_S4_HYSTERESIS_RESUME) {
        atomic_store_explicit(&mgr->backpressure_latched, 0u, memory_order_release);
    }
    return freed;
}

int atg_s4_rcu_publish(struct atg_s4_rcu_mgr *mgr, const struct atg_s4_policy *next_pol) {
    if (!mgr || !next_pol) return ATG_S4_EINVAL;
    if (atg_s4_policy_verify(next_pol) != ATG_S4_OK) return ATG_S4_EINVAL;

    atg_s4_rcu_try_reclaim(mgr);
    uint32_t pc = atomic_load_explicit(&mgr->pending_count, memory_order_acquire);
    uint32_t latched = atomic_load_explicit(&mgr->backpressure_latched, memory_order_acquire);
    if (pc >= ATG_S4_MAX_PENDING_RECLAIM || (latched && pc > ATG_S4_HYSTERESIS_RESUME)) {
        atomic_store_explicit(&mgr->backpressure_latched, 1u, memory_order_release);
        mgr->updates_rejected_backpressure++;
        return ATG_S4_EAGAIN;
    }

    struct atg_s4_policy *copy = (struct atg_s4_policy *)s4_alloc(mgr->alloc_ops, sizeof(*copy));
    if (!copy) {
        mgr->updates_rejected_oom++;
        return ATG_S4_ENOMEM;
    }
    uint64_t new_ep = atomic_load_explicit(&mgr->current_epoch, memory_order_acquire) + 1ULL;
    *copy = *next_pol;
    copy->epoch = new_ep;
    copy->policy_fnv1a = atg_s4_policy_fnv1a(copy);

    struct atg_s4_policy *old = atomic_exchange_explicit(&mgr->active, copy, memory_order_acq_rel);
    atomic_store_explicit(&mgr->current_epoch, new_ep, memory_order_release);

    if (old) {
        mgr->pending[pc].ptr = old;
        mgr->pending[pc].retired_epoch = new_ep - 1ULL;
        pc++;
        atomic_store_explicit(&mgr->pending_count, pc, memory_order_release);
        if (pc >= ATG_S4_MAX_PENDING_RECLAIM) {
            atomic_store_explicit(&mgr->backpressure_latched, 1u, memory_order_release);
        }
    }
    mgr->updates_accepted++;
    return ATG_S4_OK;
}

/* ==================== Prctl O(1) LUT (pinned to 7.4.0 prctl.h) ==================== */
static const uint32_t S4_PRCTL_OP_TO_BIT[64] = {
    [IK_PR_GET_KEEPCAPS]     = ATG_PRCTL_BIT_GET_KEEPCAPS,
    [IK_PR_SET_KEEPCAPS]     = ATG_PRCTL_BIT_SET_KEEPCAPS,
    [IK_PR_CAPBSET_READ]     = ATG_PRCTL_BIT_CAPBSET_READ,
    [IK_PR_CAPBSET_DROP]     = ATG_PRCTL_BIT_CAPBSET_DROP,
    [IK_PR_GET_SECUREBITS]   = ATG_PRCTL_BIT_GET_SECUREBITS,
    [IK_PR_SET_SECUREBITS]   = ATG_PRCTL_BIT_SET_SECUREBITS,
    [IK_PR_SET_NO_NEW_PRIVS] = ATG_PRCTL_BIT_SET_NO_NEW_PRIVS,
    [IK_PR_GET_NO_NEW_PRIVS] = ATG_PRCTL_BIT_GET_NO_NEW_PRIVS,
    [IK_PR_CAP_AMBIENT]      = ATG_PRCTL_BIT_CAP_AMBIENT,
};

/* ==================== K4: Landlock Net Socket Mask Pipe ==================== */
static int k4_eval_impl(const struct atg_s4_policy *pol,
                        const uint8_t * restrict req_net_masks,
                        const uint16_t * restrict af_list,
                        size_t count) {
    uint32_t inv_acc = 0u;
    uint32_t den_acc = 0u;
    const uint8_t net_all = (uint8_t)IK_LANDLOCK_ACCESS_NET_ALL;
    const uint8_t disallow = (uint8_t)(~pol->landlock_net_allowed) | pol->landlock_net_forbidden;
    const uint64_t af_allow = pol->af_allowed_mask;

    for (size_t i = 0; i < count; i++) {
        uint8_t m = req_net_masks[i];
        uint16_t af = af_list[i];
        uint32_t bad_mask = (uint32_t)(m & ~net_all);
        uint32_t bad_af = (af >= IK_AF_MAX) ? 1u : 0u;
        inv_acc |= bad_mask | bad_af;
        uint32_t safe_af = (af < IK_AF_MAX) ? af : 0u;
        uint32_t af_denied = (uint32_t)(((af_allow >> safe_af) & 1ULL) ^ 1ULL);
        uint32_t mask_denied = (uint32_t)(m & disallow);
        den_acc |= af_denied | mask_denied;
    }
    if (inv_acc) return ATG_S4_EINVAL;
    if (den_acc) return ATG_S4_EACCES;
    return ATG_S4_OK;
}

__attribute__((optimize("no-tree-vectorize")))
static int k4_eval_scalar_strict(const struct atg_s4_policy *pol,
                                 const uint8_t *req_net_masks,
                                 const uint16_t *af_list,
                                 size_t count) {
    return k4_eval_impl(pol, req_net_masks, af_list, count);
}

int atg_s4_k4_landlock_net_batch(const struct atg_s4_policy *pol,
                                 const uint8_t *req_net_masks,
                                 const uint16_t *af_list,
                                 size_t count,
                                 uint32_t force_scalar,
                                 uint32_t verify_integrity) {
    if (!pol || (count > 0 && (!req_net_masks || !af_list))) return ATG_S4_EINVAL;
    if (verify_integrity && atg_s4_policy_verify(pol) != ATG_S4_OK) return ATG_S4_EINVAL;
    if (count == 0) return ATG_S4_OK;
    return force_scalar ? k4_eval_scalar_strict(pol, req_net_masks, af_list, count)
                        : k4_eval_impl(pol, req_net_masks, af_list, count);
}

/* ==================== K5: Commoncap + Prctl + Bprm Gate ==================== */
static int k5_eval_impl(const struct atg_s4_policy *pol,
                        const uint64_t * restrict req_caps,
                        const uint32_t * restrict prctl_ops,
                        const uint32_t * restrict securebits,
                        const uint8_t * restrict new_privs_flags,
                        size_t count) {
    uint64_t inv_acc = 0ULL;
    uint64_t den_acc = 0ULL;
    const uint64_t cap_disallow = (~pol->cap_allowed_mask) | pol->cap_forbidden_mask;
    const uint32_t pr_allow = pol->prctl_allowed_ops_mask;
    const uint32_t sb_disallow = ~pol->securebits_allowed_mask;
    const uint8_t  allow_np = pol->allow_new_privs;

    for (size_t i = 0; i < count; i++) {
        uint64_t c = req_caps[i];
        uint32_t op = prctl_ops[i];
        uint32_t sb = securebits[i];
        uint8_t  np = new_privs_flags[i];

        uint64_t bad_cap_bit = c & ~IK_CAP_VALID_MASK_64;
        uint32_t op_bit = (op < 64u) ? S4_PRCTL_OP_TO_BIT[op] : 0u;
        uint64_t bad_op = (op_bit == 0u) ? 1ULL : 0ULL;
        inv_acc |= bad_cap_bit | bad_op;

        uint64_t cap_den = c & cap_disallow;
        uint64_t op_den = ((op_bit & pr_allow) == 0u) ? 1ULL : 0ULL;
        uint64_t sb_den = (uint64_t)(sb & sb_disallow);
        uint64_t np_den = (np != 0u && allow_np == 0u) ? 1ULL : 0ULL;
        den_acc |= cap_den | op_den | sb_den | np_den;
    }
    if (inv_acc) return ATG_S4_EINVAL;
    if (den_acc) return ATG_S4_EACCES;
    return ATG_S4_OK;
}

__attribute__((optimize("no-tree-vectorize")))
static int k5_eval_scalar_strict(const struct atg_s4_policy *pol,
                                 const uint64_t *req_caps,
                                 const uint32_t *prctl_ops,
                                 const uint32_t *securebits,
                                 const uint8_t *new_privs_flags,
                                 size_t count) {
    return k5_eval_impl(pol, req_caps, prctl_ops, securebits, new_privs_flags, count);
}

int atg_s4_k5_commoncap_prctl_batch(const struct atg_s4_policy *pol,
                                    const uint64_t *req_caps,
                                    const uint32_t *prctl_ops,
                                    const uint32_t *securebits,
                                    const uint8_t *new_privs_flags,
                                    size_t count,
                                    uint32_t force_scalar,
                                    uint32_t verify_integrity) {
    if (!pol || (count > 0 && (!req_caps || !prctl_ops || !securebits || !new_privs_flags)))
        return ATG_S4_EINVAL;
    if (verify_integrity && atg_s4_policy_verify(pol) != ATG_S4_OK) return ATG_S4_EINVAL;
    if (count == 0) return ATG_S4_OK;
    return force_scalar
        ? k5_eval_scalar_strict(pol, req_caps, prctl_ops, securebits, new_privs_flags, count)
        : k5_eval_impl(pol, req_caps, prctl_ops, securebits, new_privs_flags, count);
}

/* ==================== K6: Socket Create & Setsockopt Gate ==================== */
static int k6_eval_impl(const struct atg_s4_policy *pol,
                        const uint16_t * restrict af_list,
                        const uint32_t * restrict type_flags_list,
                        const uint32_t * restrict sol_levels,
                        const uint32_t * restrict optnames,
                        size_t count) {
    uint32_t inv_acc = 0u;
    uint32_t den_acc = 0u;
    const uint64_t af_allow = pol->af_allowed_mask;
    const uint16_t st_allow = pol->sock_type_allowed_mask;
    const uint32_t fl_valid = IK_SOCK_CLOEXEC | IK_SOCK_NONBLOCK;
    const uint32_t fl_disallow = ~pol->sock_flags_allowed_mask;
    const uint64_t so_lo = pol->so_opt_allowed_lo;
    const uint64_t so_hi = pol->so_opt_allowed_hi;

    for (size_t i = 0; i < count; i++) {
        uint16_t af = af_list[i];
        uint32_t tf = type_flags_list[i];
        uint32_t lvl = sol_levels[i];
        uint32_t opt = optnames[i];

        uint32_t stype = tf & IK_SOCK_TYPE_MASK;
        uint32_t sflags = tf & ~IK_SOCK_TYPE_MASK;

        uint32_t bad_af = (af >= IK_AF_MAX) ? 1u : 0u;
        uint32_t bad_fl = (sflags & ~fl_valid) ? 1u : 0u;
        uint32_t bad_opt = (lvl == IK_SOL_SOCKET && opt >= 128u) ? 1u : 0u;
        inv_acc |= bad_af | bad_fl | bad_opt;

        uint32_t safe_af = (af < IK_AF_MAX) ? af : 0u;
        uint32_t af_den = (uint32_t)(((af_allow >> safe_af) & 1ULL) ^ 1ULL);
        uint32_t st_den = (uint32_t)(((st_allow >> stype) & 1u) ^ 1u);
        uint32_t fl_den = (sflags & fl_disallow) ? 1u : 0u;
        uint32_t opt_den = 0u;
        if (lvl == IK_SOL_SOCKET) {
            uint32_t safe_opt = (opt < 128u) ? opt : 0u;
            uint64_t word = (safe_opt < 64u) ? so_lo : so_hi;
            opt_den = (uint32_t)(((word >> (safe_opt & 63u)) & 1ULL) ^ 1ULL);
        } else if (lvl != 0u) {
            opt_den = 1u; /* Fail-Closed for unknown non-zero socket level */
        }
        den_acc |= af_den | st_den | fl_den | opt_den;
    }
    if (inv_acc) return ATG_S4_EINVAL;
    if (den_acc) return ATG_S4_EACCES;
    return ATG_S4_OK;
}

__attribute__((optimize("no-tree-vectorize")))
static int k6_eval_scalar_strict(const struct atg_s4_policy *pol,
                                 const uint16_t *af_list,
                                 const uint32_t *type_flags_list,
                                 const uint32_t *sol_levels,
                                 const uint32_t *optnames,
                                 size_t count) {
    return k6_eval_impl(pol, af_list, type_flags_list, sol_levels, optnames, count);
}

int atg_s4_k6_socket_gate_batch(const struct atg_s4_policy *pol,
                                const uint16_t *af_list,
                                const uint32_t *type_flags_list,
                                const uint32_t *sol_levels,
                                const uint32_t *optnames,
                                size_t count,
                                uint32_t force_scalar,
                                uint32_t verify_integrity) {
    if (!pol || (count > 0 && (!af_list || !type_flags_list || !sol_levels || !optnames)))
        return ATG_S4_EINVAL;
    if (verify_integrity && atg_s4_policy_verify(pol) != ATG_S4_OK) return ATG_S4_EINVAL;
    if (count == 0) return ATG_S4_OK;
    return force_scalar
        ? k6_eval_scalar_strict(pol, af_list, type_flags_list, sol_levels, optnames, count)
        : k6_eval_impl(pol, af_list, type_flags_list, sol_levels, optnames, count);
}

/* ==================== K7: Landlock FS Access Mask Pipe (K2 Bitmap Primitive) ==================== */
static int k7_eval_impl(const struct atg_s4_policy *pol,
                        const uint32_t * restrict req_fs_masks,
                        size_t count) {
    uint32_t inv_acc = 0u;
    uint32_t den_acc = 0u;
    const uint32_t fs_all = (uint32_t)IK_LANDLOCK_ACCESS_FS_ALL;
    const uint32_t allow = pol->landlock_fs_allowed;
    const uint32_t forbid = pol->landlock_fs_forbidden;

    for (size_t i = 0; i < count; i++) {
        uint32_t s = req_fs_masks[i];
        inv_acc |= (s & ~fs_all);
        /* Reused K2 bitmap quarantine primitive: (s & ~allowed) | (s & forbidden) */
        den_acc |= (s & ~allow) | (s & forbid);
    }
    if (inv_acc) return ATG_S4_EINVAL;
    if (den_acc) return ATG_S4_EACCES;
    return ATG_S4_OK;
}

__attribute__((optimize("no-tree-vectorize")))
static int k7_eval_scalar_strict(const struct atg_s4_policy *pol,
                                 const uint32_t *req_fs_masks,
                                 size_t count) {
    return k7_eval_impl(pol, req_fs_masks, count);
}

int atg_s4_k7_landlock_fs_batch(const struct atg_s4_policy *pol,
                                const uint32_t *req_fs_masks,
                                size_t count,
                                uint32_t force_scalar,
                                uint32_t verify_integrity) {
    if (!pol || (count > 0 && !req_fs_masks)) return ATG_S4_EINVAL;
    if (verify_integrity && atg_s4_policy_verify(pol) != ATG_S4_OK) return ATG_S4_EINVAL;
    if (count == 0) return ATG_S4_OK;
    return force_scalar ? k7_eval_scalar_strict(pol, req_fs_masks, count)
                        : k7_eval_impl(pol, req_fs_masks, count);
}

/* ==================== Sequential Baseline S4_B0 (Multi-Branch Reference) ==================== */
int atg_s4_b0_k4_sequential(const struct atg_s4_policy *pol, const uint8_t *req_net_masks,
                            const uint16_t *af_list, size_t count) {
    if (!pol || (count > 0 && (!req_net_masks || !af_list))) return ATG_S4_EINVAL;
    int first_err = ATG_S4_OK;
    for (size_t i = 0; i < count; i++) {
        uint8_t m = req_net_masks[i];
        uint16_t af = af_list[i];
        if ((m & ~(uint8_t)IK_LANDLOCK_ACCESS_NET_ALL) != 0u) return ATG_S4_EINVAL;
        if (af >= IK_AF_MAX) return ATG_S4_EINVAL;
        if (((pol->af_allowed_mask >> af) & 1ULL) == 0ULL) {
            if (first_err == ATG_S4_OK) first_err = ATG_S4_EACCES;
        }
        if ((m & ~pol->landlock_net_allowed) != 0u) {
            if (first_err == ATG_S4_OK) first_err = ATG_S4_EACCES;
        }
        if ((m & pol->landlock_net_forbidden) != 0u) {
            if (first_err == ATG_S4_OK) first_err = ATG_S4_EACCES;
        }
    }
    return first_err;
}

int atg_s4_b0_k5_sequential(const struct atg_s4_policy *pol, const uint64_t *req_caps,
                            const uint32_t *prctl_ops, const uint32_t *securebits,
                            const uint8_t *new_privs_flags, size_t count) {
    if (!pol || (count > 0 && (!req_caps || !prctl_ops || !securebits || !new_privs_flags)))
        return ATG_S4_EINVAL;
    int first_err = ATG_S4_OK;
    for (size_t i = 0; i < count; i++) {
        uint64_t c = req_caps[i];
        uint32_t op = prctl_ops[i];
        uint32_t sb = securebits[i];
        uint8_t  np = new_privs_flags[i];
        if ((c & ~IK_CAP_VALID_MASK_64) != 0ULL) return ATG_S4_EINVAL;
        uint32_t bit = 0u;
        switch (op) {
            case IK_PR_GET_KEEPCAPS:     bit = ATG_PRCTL_BIT_GET_KEEPCAPS; break;
            case IK_PR_SET_KEEPCAPS:     bit = ATG_PRCTL_BIT_SET_KEEPCAPS; break;
            case IK_PR_CAPBSET_READ:     bit = ATG_PRCTL_BIT_CAPBSET_READ; break;
            case IK_PR_CAPBSET_DROP:     bit = ATG_PRCTL_BIT_CAPBSET_DROP; break;
            case IK_PR_GET_SECUREBITS:   bit = ATG_PRCTL_BIT_GET_SECUREBITS; break;
            case IK_PR_SET_SECUREBITS:   bit = ATG_PRCTL_BIT_SET_SECUREBITS; break;
            case IK_PR_SET_NO_NEW_PRIVS: bit = ATG_PRCTL_BIT_SET_NO_NEW_PRIVS; break;
            case IK_PR_GET_NO_NEW_PRIVS: bit = ATG_PRCTL_BIT_GET_NO_NEW_PRIVS; break;
            case IK_PR_CAP_AMBIENT:      bit = ATG_PRCTL_BIT_CAP_AMBIENT; break;
            default: return ATG_S4_EINVAL;
        }
        if ((c & ~pol->cap_allowed_mask) != 0ULL || (c & pol->cap_forbidden_mask) != 0ULL) {
            if (first_err == ATG_S4_OK) first_err = ATG_S4_EACCES;
        }
        if ((bit & pol->prctl_allowed_ops_mask) == 0u) {
            if (first_err == ATG_S4_OK) first_err = ATG_S4_EACCES;
        }
        if ((sb & ~pol->securebits_allowed_mask) != 0u) {
            if (first_err == ATG_S4_OK) first_err = ATG_S4_EACCES;
        }
        if (np != 0u && pol->allow_new_privs == 0u) {
            if (first_err == ATG_S4_OK) first_err = ATG_S4_EACCES;
        }
    }
    return first_err;
}

int atg_s4_b0_k6_sequential(const struct atg_s4_policy *pol, const uint16_t *af_list,
                            const uint32_t *type_flags_list, const uint32_t *sol_levels,
                            const uint32_t *optnames, size_t count) {
    if (!pol || (count > 0 && (!af_list || !type_flags_list || !sol_levels || !optnames)))
        return ATG_S4_EINVAL;
    int first_err = ATG_S4_OK;
    for (size_t i = 0; i < count; i++) {
        uint16_t af = af_list[i];
        uint32_t tf = type_flags_list[i];
        uint32_t lvl = sol_levels[i];
        uint32_t opt = optnames[i];
        uint32_t stype = tf & IK_SOCK_TYPE_MASK;
        uint32_t sflags = tf & ~IK_SOCK_TYPE_MASK;
        if (af >= IK_AF_MAX) return ATG_S4_EINVAL;
        if ((sflags & ~(IK_SOCK_CLOEXEC | IK_SOCK_NONBLOCK)) != 0u) return ATG_S4_EINVAL;
        if (lvl == IK_SOL_SOCKET && opt >= 128u) return ATG_S4_EINVAL;
        if (((pol->af_allowed_mask >> af) & 1ULL) == 0ULL) {
            if (first_err == ATG_S4_OK) first_err = ATG_S4_EACCES;
        }
        if (((pol->sock_type_allowed_mask >> stype) & 1u) == 0u) {
            if (first_err == ATG_S4_OK) first_err = ATG_S4_EACCES;
        }
        if ((sflags & ~pol->sock_flags_allowed_mask) != 0u) {
            if (first_err == ATG_S4_OK) first_err = ATG_S4_EACCES;
        }
        if (lvl == IK_SOL_SOCKET) {
            uint64_t w = (opt < 64u) ? pol->so_opt_allowed_lo : pol->so_opt_allowed_hi;
            if (((w >> (opt & 63u)) & 1ULL) == 0ULL) {
                if (first_err == ATG_S4_OK) first_err = ATG_S4_EACCES;
            }
        } else if (lvl != 0u) {
            if (first_err == ATG_S4_OK) first_err = ATG_S4_EACCES;
        }
    }
    return first_err;
}

int atg_s4_b0_k7_sequential(const struct atg_s4_policy *pol, const uint32_t *req_fs_masks, size_t count) {
    if (!pol || (count > 0 && !req_fs_masks)) return ATG_S4_EINVAL;
    int first_err = ATG_S4_OK;
    for (size_t i = 0; i < count; i++) {
        uint32_t s = req_fs_masks[i];
        if ((s & ~(uint32_t)IK_LANDLOCK_ACCESS_FS_ALL) != 0u) return ATG_S4_EINVAL;
        if ((s & ~pol->landlock_fs_allowed) != 0u || (s & pol->landlock_fs_forbidden) != 0u) {
            if (first_err == ATG_S4_OK) first_err = ATG_S4_EACCES;
        }
    }
    return first_err;
}
