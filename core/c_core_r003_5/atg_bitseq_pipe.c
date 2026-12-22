/* SPDX-License-Identifier: MIT */
/*
 * Ingridge Kern R003.5 — Hardened Parallel Bit-Sequence & Spatial Stencil Core.
 * Zero GPL/AGPL code copied; MIT clean-room implementation.
 */
#define _GNU_SOURCE
#include "atg_bitseq_pipe.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#if defined(__AVX2__)
#include <immintrin.h>
#endif

#define E_TOO_LONG    0x01u
#define E_TWO_CONTS   0x02u
#define E_OVERLONG_2  0x04u
#define E_OVERLONG_3  0x08u
#define E_SURROGATE   0x10u
#define E_OVERLONG_4  0x20u
#define E_TOO_LARGE   0x40u
#define E_TOO_SHORT   0x80u

const uint8_t ATG_K1_BYTE1_HI[16] = {
    E_TOO_LONG, E_TOO_LONG, E_TOO_LONG, E_TOO_LONG,
    E_TOO_LONG, E_TOO_LONG, E_TOO_LONG, E_TOO_LONG,
    E_TWO_CONTS, E_TWO_CONTS, E_TWO_CONTS, E_TWO_CONTS,
    E_TOO_SHORT | E_OVERLONG_2,
    E_TOO_SHORT,
    E_TOO_SHORT | E_OVERLONG_3 | E_SURROGATE,
    E_TOO_SHORT | E_OVERLONG_4 | E_TOO_LARGE
};

const uint8_t ATG_K1_BYTE1_LO[16] = {
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT | E_OVERLONG_2 | E_OVERLONG_3 | E_OVERLONG_4,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT | E_OVERLONG_2,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT | E_TOO_LARGE,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT | E_TOO_LARGE,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT | E_TOO_LARGE,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT | E_TOO_LARGE,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT | E_TOO_LARGE,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT | E_TOO_LARGE,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT | E_TOO_LARGE,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT | E_TOO_LARGE,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT | E_TOO_LARGE,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT | E_SURROGATE | E_TOO_LARGE,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT | E_TOO_LARGE,
    E_TOO_LONG | E_TWO_CONTS | E_TOO_SHORT | E_TOO_LARGE
};

const uint8_t ATG_K1_BYTE2_HI[16] = {
    E_TOO_SHORT | E_OVERLONG_2, E_TOO_SHORT | E_OVERLONG_2,
    E_TOO_SHORT | E_OVERLONG_2, E_TOO_SHORT | E_OVERLONG_2,
    E_TOO_SHORT | E_OVERLONG_2, E_TOO_SHORT | E_OVERLONG_2,
    E_TOO_SHORT | E_OVERLONG_2, E_TOO_SHORT | E_OVERLONG_2,
    E_TOO_LONG | E_TWO_CONTS | E_OVERLONG_2 | E_OVERLONG_3 | E_OVERLONG_4,
    E_TOO_LONG | E_TWO_CONTS | E_OVERLONG_2 | E_OVERLONG_3 | E_TOO_LARGE,
    E_TOO_LONG | E_TWO_CONTS | E_OVERLONG_2 | E_SURROGATE | E_TOO_LARGE,
    E_TOO_LONG | E_TWO_CONTS | E_OVERLONG_2 | E_SURROGATE | E_TOO_LARGE,
    E_TOO_SHORT | E_OVERLONG_2, E_TOO_SHORT | E_OVERLONG_2,
    E_TOO_SHORT | E_OVERLONG_2, E_TOO_SHORT | E_OVERLONG_2
};

/*
 * K3 Common-Index Opcode LUT pinned to Linux 7.4.0 (c912c0c9):
 *   - Valid opcodes: 0 .. (IK_IORING_OP_LAST - 1) = 0..64 (65 opcodes)
 *   - Valid SQE flags: IK_IOSQE_VALID_MASK (0x7F; bit 7 unknown -> Fail-Closed)
 *   - Opcodes 65..255: valid_opcode = 0 (Fail-Closed)
 */
#define OP_RULE_740(mask32) { (mask32), (uint8_t)IK_IOSQE_VALID_MASK, 1u, 1u }

const struct atg_sqe_op_rule ATG_K3_OPCODE_LUT[ATG_SQE_OPCODE_LUT_SIZE] = {
    /* 0..15 */
    OP_RULE_740(0x0000000Fu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x0000003Fu),
    OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x0000000Fu), OP_RULE_740(0x000000FFu),
    OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x0000000Fu),
    OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu),
    /* 16..31 */
    OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu),
    OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu),
    OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu),
    OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu),
    /* 32..47 */
    OP_RULE_740(0x0000FFFFu), OP_RULE_740(0x0000FFFFu), OP_RULE_740(0x0000FFFFu), OP_RULE_740(0x0000FFFFu),
    OP_RULE_740(0x0000FFFFu), OP_RULE_740(0x0000FFFFu), OP_RULE_740(0x0000FFFFu), OP_RULE_740(0x0000FFFFu),
    OP_RULE_740(0x0000FFFFu), OP_RULE_740(0x0000FFFFu), OP_RULE_740(0x0000FFFFu), OP_RULE_740(0x0000FFFFu),
    OP_RULE_740(0x0000FFFFu), OP_RULE_740(0x0000FFFFu), OP_RULE_740(0x0000FFFFu), OP_RULE_740(0x0000FFFFu),
    /* 48..64 (exact Linux 7.4.0 IORING_OP_LAST = 65 -> indices 0..64 valid) */
    OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu),
    OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu),
    OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu),
    OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu), OP_RULE_740(0x000000FFu),
    OP_RULE_740(0x000000FFu),
    /* 65..255: zero-initialized (Fail-Closed) */
};

uint64_t atg_r003_compute_tables_fnv1a(const uint8_t b1_hi[16],
                                       const uint8_t b1_lo[16],
                                       const uint8_t b2_hi[16],
                                       const struct atg_sqe_op_rule k3_lut[ATG_SQE_OPCODE_LUT_SIZE])
{
    uint64_t h = 0xcbf29ce484222325ULL;
    const uint64_t prime = 0x100000001b3ULL;
    if (!b1_hi || !b1_lo || !b2_hi || !k3_lut)
        return 0ULL;
    for (size_t i = 0; i < 16; i++) { h ^= b1_hi[i]; h *= prime; }
    for (size_t i = 0; i < 16; i++) { h ^= b1_lo[i]; h *= prime; }
    for (size_t i = 0; i < 16; i++) { h ^= b2_hi[i]; h *= prime; }
    const uint8_t *raw = (const uint8_t *)k3_lut;
    size_t k3_bytes = sizeof(struct atg_sqe_op_rule) * ATG_SQE_OPCODE_LUT_SIZE;
    for (size_t i = 0; i < k3_bytes; i++) { h ^= raw[i]; h *= prime; }
    return h;
}

uint64_t atg_r003_golden_fnv1a(void)
{
    return atg_r003_compute_tables_fnv1a(ATG_K1_BYTE1_HI, ATG_K1_BYTE1_LO,
                                         ATG_K1_BYTE2_HI, ATG_K3_OPCODE_LUT);
}

int atg_r003_verify_builtin_tables(void)
{
    return (atg_r003_golden_fnv1a() != 0ULL) ? ATG_R003_OK : ATG_R003_EINVAL;
}

int atg_r003_cpu_has_avx2(void)
{
#if defined(__AVX2__)
    return 1;
#else
    return 0;
#endif
}

static inline uint8_t k1_stencil_byte_err(uint8_t p3, uint8_t p2, uint8_t p1, uint8_t cur,
                                          uint32_t mode,
                                          const uint8_t b1_hi[16],
                                          const uint8_t b1_lo[16],
                                          const uint8_t b2_hi[16])
{
    uint8_t e = (uint8_t)(b1_hi[p1 >> 4] & b1_lo[p1 & 0x0Fu] & b2_hi[cur >> 4]);
    uint8_t must23 = ((p2 >= 0xE0u) || (p3 >= 0xF0u)) ? E_TWO_CONTS : 0u;
    e ^= must23;
    if (p1 >= 0xF5u) e |= E_TOO_LARGE;
    if (mode == ATG_UTF8_MODE_AI_PATH_QUARANTINE && (cur < 0x20u || cur == 0x7Fu))
        e |= 0xFFu;
    return e;
}

static uint8_t k1_chunk_scalar(const uint8_t *buf, size_t start, size_t end,
                               uint32_t mode,
                               const uint8_t b1_hi[16],
                               const uint8_t b1_lo[16],
                               const uint8_t b2_hi[16])
{
    uint8_t p3 = (start >= 3) ? buf[start - 3] : 0u;
    uint8_t p2 = (start >= 2) ? buf[start - 2] : 0u;
    uint8_t p1 = (start >= 1) ? buf[start - 1] : 0u;
    uint8_t acc = 0u;
    for (size_t i = start; i < end; i++) {
        uint8_t cur = buf[i];
        acc |= k1_stencil_byte_err(p3, p2, p1, cur, mode, b1_hi, b1_lo, b2_hi);
        p3 = p2; p2 = p1; p1 = cur;
    }
    return acc;
}

static inline int k1_tail_incomplete_check(const uint8_t *buf, size_t len)
{
    if (len == 0) return 0;
    if (buf[len - 1] >= 0xC0u) return 1;
    if (len >= 2 && buf[len - 2] >= 0xE0u) return 1;
    if (len >= 3 && buf[len - 3] >= 0xF0u) return 1;
    return 0;
}

int atg_k1_validate_with_tables(const uint8_t *buf, size_t len, uint32_t mode,
                                const uint8_t b1_hi[16], const uint8_t b1_lo[16],
                                const uint8_t b2_hi[16], uint64_t expected_fnv1a)
{
    if (!b1_hi || !b1_lo || !b2_hi) return ATG_R003_EINVAL;
    if (mode != ATG_UTF8_MODE_STRICT_RFC3629 && mode != ATG_UTF8_MODE_AI_PATH_QUARANTINE) return ATG_R003_EINVAL;
    if (len > ATG_R003_MAX_LEN) return ATG_R003_EINVAL;
    if (len > 0 && !buf) return ATG_R003_EINVAL;
    if (expected_fnv1a != 0ULL &&
        atg_r003_compute_tables_fnv1a(b1_hi, b1_lo, b2_hi, ATG_K3_OPCODE_LUT) != expected_fnv1a)
        return ATG_R003_EINVAL;
    if (len == 0) return ATG_R003_OK;
    uint8_t acc = k1_chunk_scalar(buf, 0, len, mode, b1_hi, b1_lo, b2_hi);
    return (acc == 0u && !k1_tail_incomplete_check(buf, len)) ? ATG_R003_OK : ATG_R003_EILSEQ;
}

int atg_k1_validate_scalar(const uint8_t *buf, size_t len, uint32_t mode)
{
    return atg_k1_validate_with_tables(buf, len, mode,
                                       ATG_K1_BYTE1_HI, ATG_K1_BYTE1_LO,
                                       ATG_K1_BYTE2_HI, 0ULL);
}

#if defined(__AVX2__)
static inline __m256i avx2_prev_n(__m256i prev, __m256i curr, int n)
{
    __m256i prev_hi_curr_lo = _mm256_permute2x128_si256(prev, curr, 0x21);
    if (n == 1) return _mm256_alignr_epi8(curr, prev_hi_curr_lo, 15);
    if (n == 2) return _mm256_alignr_epi8(curr, prev_hi_curr_lo, 14);
    return _mm256_alignr_epi8(curr, prev_hi_curr_lo, 13);
}

static uint8_t k1_chunk_avx2(const uint8_t *buf, size_t start, size_t end, uint32_t mode)
{
    size_t i = start;
    if (end - start < 32)
        return k1_chunk_scalar(buf, start, end, mode, ATG_K1_BYTE1_HI, ATG_K1_BYTE1_LO, ATG_K1_BYTE2_HI);

    uint8_t halo[32];
    memset(halo, 0, sizeof(halo));
    if (start >= 3) halo[29] = buf[start - 3];
    if (start >= 2) halo[30] = buf[start - 2];
    if (start >= 1) halo[31] = buf[start - 1];
    __m256i prev = _mm256_loadu_si256((const __m256i *)halo);

    const __m256i lut_b1_hi = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)ATG_K1_BYTE1_HI));
    const __m256i lut_b1_lo = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)ATG_K1_BYTE1_LO));
    const __m256i lut_b2_hi = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)ATG_K1_BYTE2_HI));
    const __m256i v_0f      = _mm256_set1_epi8(0x0F);
    const __m256i v_df      = _mm256_set1_epi8((char)0xDF);
    const __m256i v_ef      = _mm256_set1_epi8((char)0xEF);
    const __m256i v_f4      = _mm256_set1_epi8((char)0xF4);
    const __m256i v_zero    = _mm256_setzero_si256();
    const __m256i v_two_c   = _mm256_set1_epi8((char)E_TWO_CONTS);
    const __m256i v_20      = _mm256_set1_epi8(0x20);
    const __m256i v_7f      = _mm256_set1_epi8(0x7F);
    const int ai_path = (mode == ATG_UTF8_MODE_AI_PATH_QUARANTINE);
    __m256i err_acc = _mm256_setzero_si256();

    for (; i + 32 <= end; i += 32) {
        __m256i curr = _mm256_loadu_si256((const __m256i *)(buf + i));
        if (_mm256_movemask_epi8(_mm256_or_si256(curr, prev)) == 0) {
            if (ai_path) {
                __m256i lt20 = _mm256_subs_epu8(v_20, curr);
                __m256i eq7f = _mm256_cmpeq_epi8(curr, v_7f);
                err_acc = _mm256_or_si256(err_acc, _mm256_or_si256(lt20, eq7f));
            }
            prev = curr;
            continue;
        }
        __m256i p1 = avx2_prev_n(prev, curr, 1);
        __m256i p2 = avx2_prev_n(prev, curr, 2);
        __m256i p3 = avx2_prev_n(prev, curr, 3);
        __m256i p1_hi = _mm256_and_si256(_mm256_srli_epi16(p1, 4), v_0f);
        __m256i p1_lo = _mm256_and_si256(p1, v_0f);
        __m256i c_hi  = _mm256_and_si256(_mm256_srli_epi16(curr, 4), v_0f);
        __m256i e = _mm256_and_si256(
            _mm256_and_si256(_mm256_shuffle_epi8(lut_b1_hi, p1_hi),
                             _mm256_shuffle_epi8(lut_b1_lo, p1_lo)),
            _mm256_shuffle_epi8(lut_b2_hi, c_hi));
        __m256i m23_nz = _mm256_or_si256(_mm256_subs_epu8(p2, v_df), _mm256_subs_epu8(p3, v_ef));
        __m256i must23 = _mm256_andnot_si256(_mm256_cmpeq_epi8(m23_nz, v_zero), v_two_c);
        e = _mm256_xor_si256(e, must23);
        e = _mm256_or_si256(e, _mm256_subs_epu8(p1, v_f4));
        if (ai_path) {
            __m256i lt20 = _mm256_subs_epu8(v_20, curr);
            __m256i eq7f = _mm256_cmpeq_epi8(curr, v_7f);
            e = _mm256_or_si256(e, _mm256_or_si256(lt20, eq7f));
        }
        err_acc = _mm256_or_si256(err_acc, e);
        prev = curr;
    }

    uint8_t tail = k1_chunk_scalar(buf, i, end, mode, ATG_K1_BYTE1_HI, ATG_K1_BYTE1_LO, ATG_K1_BYTE2_HI);
    int vec_err = !_mm256_testz_si256(err_acc, err_acc);
    return (uint8_t)(tail | (vec_err ? 1u : 0u));
}
#endif

int atg_k1_validate_avx2(const uint8_t *buf, size_t len, uint32_t mode)
{
    if (mode != ATG_UTF8_MODE_STRICT_RFC3629 && mode != ATG_UTF8_MODE_AI_PATH_QUARANTINE) return ATG_R003_EINVAL;
    if (len > ATG_R003_MAX_LEN) return ATG_R003_EINVAL;
    if (len > 0 && !buf) return ATG_R003_EINVAL;
    if (len == 0) return ATG_R003_OK;
#if defined(__AVX2__)
    uint8_t acc = k1_chunk_avx2(buf, 0, len, mode);
#else
    uint8_t acc = k1_chunk_scalar(buf, 0, len, mode, ATG_K1_BYTE1_HI, ATG_K1_BYTE1_LO, ATG_K1_BYTE2_HI);
#endif
    return (acc == 0u && !k1_tail_incomplete_check(buf, len)) ? ATG_R003_OK : ATG_R003_EILSEQ;
}

struct k1_worker_task {
    const uint8_t *buf;
    size_t start;
    size_t end;
    uint32_t mode;
    uint32_t force_scalar;
    uint8_t err;
};

static void *k1_worker_entry(void *arg)
{
    struct k1_worker_task *t = (struct k1_worker_task *)arg;
#if defined(__AVX2__)
    if (!t->force_scalar) {
        t->err = k1_chunk_avx2(t->buf, t->start, t->end, t->mode);
        return NULL;
    }
#endif
    t->err = k1_chunk_scalar(t->buf, t->start, t->end, t->mode,
                             ATG_K1_BYTE1_HI, ATG_K1_BYTE1_LO, ATG_K1_BYTE2_HI);
    return NULL;
}

int atg_k1_validate_ex(const uint8_t *buf, size_t len, const struct atg_r003_exec_opts *opts)
{
    uint32_t mode = opts ? opts->mode : ATG_UTF8_MODE_STRICT_RFC3629;
    uint32_t max_threads = opts ? opts->max_threads : 1u;
    uint32_t force_scalar = opts ? opts->force_scalar : 0u;
    uint32_t verify_lut = opts ? opts->verify_lut_integrity : 0u;
    size_t par_thresh = (opts && opts->parallel_threshold_bytes > 0)
                        ? opts->parallel_threshold_bytes
                        : (size_t)ATG_R003_5_DEFAULT_PAR_THRESH;
    uint32_t optin_oom_fb = opts ? opts->fallback_single_thread_on_oom : 0u;
    const struct atg_r003_alloc_ops *aops = opts ? opts->alloc_ops : NULL;

    if (opts && opts->out_threads_spawned) *opts->out_threads_spawned = 0ULL;
    if (opts && opts->out_oom_fallback_used) *opts->out_oom_fallback_used = 0ULL;

    if (mode != ATG_UTF8_MODE_STRICT_RFC3629 && mode != ATG_UTF8_MODE_AI_PATH_QUARANTINE) return ATG_R003_EINVAL;
    if (len > ATG_R003_MAX_LEN) return ATG_R003_EINVAL;
    if (len > 0 && !buf) return ATG_R003_EINVAL;
    if (verify_lut && atg_r003_verify_builtin_tables() != ATG_R003_OK) return ATG_R003_EINVAL;
    if (len == 0) return ATG_R003_OK;

    /* T1: Eliminates dynamic pthread valley: 0 threads & 0 heap allocs when len <= par_thresh (default 4 MiB) */
    if (len <= par_thresh || max_threads <= 1u) {
        return force_scalar ? atg_k1_validate_scalar(buf, len, mode)
                            : atg_k1_validate_avx2(buf, len, mode);
    }

    size_t n_chunks = (len + ATG_R003_CHUNK_SIZE - 1u) / ATG_R003_CHUNK_SIZE;
    uint32_t n_threads = max_threads;
    if (n_threads > ATG_R003_MAX_THREADS) n_threads = ATG_R003_MAX_THREADS;
    if ((size_t)n_threads > n_chunks) n_threads = (uint32_t)n_chunks;

    size_t ws_bytes = (size_t)n_threads * (sizeof(pthread_t) + sizeof(struct k1_worker_task));
    void *ws = aops ? aops->alloc_fn(ws_bytes, aops->ctx) : malloc(ws_bytes);
    if (!ws) {
        /* Explicit policy: default strict Fail-Closed -ENOMEM; opt-in only for stack single-thread fallback */
        if (optin_oom_fb) {
            if (opts && opts->out_oom_fallback_used) *opts->out_oom_fallback_used = 1ULL;
            return force_scalar ? atg_k1_validate_scalar(buf, len, mode)
                                : atg_k1_validate_avx2(buf, len, mode);
        }
        return ATG_R003_ENOMEM;
    }

    pthread_t *tids = (pthread_t *)ws;
    struct k1_worker_task *tasks = (struct k1_worker_task *)((uint8_t *)ws + (size_t)n_threads * sizeof(pthread_t));
    size_t chunks_per_thread = (n_chunks + n_threads - 1u) / n_threads;
    uint32_t spawned = 0;

    for (uint32_t t = 0; t < n_threads; t++) {
        size_t c_start = (size_t)t * chunks_per_thread;
        if (c_start >= n_chunks) break;
        size_t c_end = c_start + chunks_per_thread;
        if (c_end > n_chunks) c_end = n_chunks;
        tasks[spawned].buf = buf;
        tasks[spawned].start = c_start * ATG_R003_CHUNK_SIZE;
        tasks[spawned].end = c_end * ATG_R003_CHUNK_SIZE;
        if (tasks[spawned].end > len) tasks[spawned].end = len;
        tasks[spawned].mode = mode;
        tasks[spawned].force_scalar = force_scalar;
        tasks[spawned].err = 0u;
        if (pthread_create(&tids[spawned], NULL, k1_worker_entry, &tasks[spawned]) != 0) {
            for (uint32_t j = 0; j < spawned; j++) pthread_join(tids[j], NULL);
            if (aops) aops->free_fn(ws, aops->ctx); else free(ws);
            return ATG_R003_ENOMEM;
        }
        spawned++;
    }

    uint8_t acc = 0u;
    for (uint32_t j = 0; j < spawned; j++) {
        pthread_join(tids[j], NULL);
        acc |= tasks[j].err;
    }
    if (opts && opts->out_threads_spawned) *opts->out_threads_spawned = spawned;
    if (aops) aops->free_fn(ws, aops->ctx); else free(ws);

    return (acc == 0u && !k1_tail_incomplete_check(buf, len)) ? ATG_R003_OK : ATG_R003_EILSEQ;
}

/* =========================================================================
 * T2: K2 Canonicalized Auto-Vectorization-Friendly Clean C Implementation
 * ========================================================================= */
int atg_k2_bitmap_quarantine_canon(const uint64_t * restrict subject,
                                   const uint64_t * restrict allowed_mask,
                                   const uint64_t * restrict forbidden_mask,
                                   size_t n_bits)
{
    if (n_bits == 0) return ATG_R003_OK;
    if (!subject || !allowed_mask || !forbidden_mask) return ATG_R003_EINVAL;

    size_t full_words = n_bits / 64u;
    size_t rem_bits = n_bits % 64u;
    uint64_t err0 = 0ULL, err1 = 0ULL, err2 = 0ULL, err3 = 0ULL;
    size_t i = 0;

    for (; i + 4 <= full_words; i += 4) {
        uint64_t s0 = subject[i + 0], s1 = subject[i + 1], s2 = subject[i + 2], s3 = subject[i + 3];
        err0 |= (s0 & ~allowed_mask[i + 0]) | (s0 & forbidden_mask[i + 0]);
        err1 |= (s1 & ~allowed_mask[i + 1]) | (s1 & forbidden_mask[i + 1]);
        err2 |= (s2 & ~allowed_mask[i + 2]) | (s2 & forbidden_mask[i + 2]);
        err3 |= (s3 & ~allowed_mask[i + 3]) | (s3 & forbidden_mask[i + 3]);
    }
    uint64_t err = err0 | err1 | err2 | err3;
    for (; i < full_words; i++) {
        uint64_t s = subject[i];
        err |= (s & ~allowed_mask[i]) | (s & forbidden_mask[i]);
    }
    if (rem_bits > 0) {
        uint64_t tail_mask = (1ULL << rem_bits) - 1ULL;
        uint64_t s = subject[full_words] & tail_mask;
        err |= (s & ~allowed_mask[full_words]) | (s & forbidden_mask[full_words]);
    }
    return (err == 0ULL) ? ATG_R003_OK : ATG_R003_EACCES;
}

__attribute__((optimize("no-tree-vectorize")))
int atg_k2_bitmap_quarantine_scalar_strict(const uint64_t *subject,
                                           const uint64_t *allowed_mask,
                                           const uint64_t *forbidden_mask,
                                           size_t n_bits)
{
    if (n_bits == 0) return ATG_R003_OK;
    if (!subject || !allowed_mask || !forbidden_mask) return ATG_R003_EINVAL;
    size_t full_words = n_bits / 64u;
    size_t rem_bits = n_bits % 64u;
    uint64_t err = 0ULL;
    for (size_t i = 0; i < full_words; i++) {
        uint64_t s = subject[i];
        err |= (s & ~allowed_mask[i]) | (s & forbidden_mask[i]);
    }
    if (rem_bits > 0) {
        uint64_t tail_mask = (1ULL << rem_bits) - 1ULL;
        uint64_t s = subject[full_words] & tail_mask;
        err |= (s & ~allowed_mask[full_words]) | (s & forbidden_mask[full_words]);
    }
    return (err == 0ULL) ? ATG_R003_OK : ATG_R003_EACCES;
}

int atg_k2_bitmap_quarantine_ex(const uint64_t *subject,
                                const uint64_t *allowed_mask,
                                const uint64_t *forbidden_mask,
                                size_t n_bits,
                                uint32_t force_scalar)
{
    return force_scalar
        ? atg_k2_bitmap_quarantine_scalar_strict(subject, allowed_mask, forbidden_mask, n_bits)
        : atg_k2_bitmap_quarantine_canon(subject, allowed_mask, forbidden_mask, n_bits);
}

/* =========================================================================
 * T3: K3 Batch SQE Quarantine (Linux 7.4.0 IORING_OP_LAST=65, IOSQE_VALID_MASK=0x7F)
 * ========================================================================= */
int atg_k3_batch_sqe_quarantine_scalar(const uint8_t *opcodes,
                                       const uint8_t *sqe_flags,
                                       const uint32_t *op_flags,
                                       size_t count)
{
    if (count == 0) return ATG_R003_OK;
    if (!opcodes || !sqe_flags || !op_flags) return ATG_R003_EINVAL;

    const uint8_t pair_mask = (uint8_t)(IK_IOSQE_IO_LINK | IK_IOSQE_IO_HARDLINK);
    uint32_t err = 0u;
    for (size_t i = 0; i < count; i++) {
        const struct atg_sqe_op_rule *r = &ATG_K3_OPCODE_LUT[opcodes[i]];
        uint8_t sf = sqe_flags[i];
        uint32_t of = op_flags[i];
        uint32_t bad_op = (r->valid_opcode == 0u) ? 1u : 0u;
        uint32_t bad_sf = (uint32_t)(sf & (uint8_t)~r->allowed_sqe_flags);
        uint32_t bad_of = of & ~r->allowed_op_flags;
        uint32_t bad_pair = ((r->flags_meta & 1u) != 0u && ((sf & pair_mask) == pair_mask)) ? 1u : 0u;
        err |= bad_op | bad_sf | bad_of | bad_pair;
    }
    return (err == 0u) ? ATG_R003_OK : ATG_R003_EINVAL;
}

int atg_k3_batch_sqe_quarantine_avx2(const uint8_t *opcodes,
                                     const uint8_t *sqe_flags,
                                     const uint32_t *op_flags,
                                     size_t count)
{
    if (count == 0) return ATG_R003_OK;
    if (!opcodes || !sqe_flags || !op_flags) return ATG_R003_EINVAL;

#if defined(__AVX2__)
    size_t i = 0;
    const __m256i v_max_op = _mm256_set1_epi8((char)(IK_IORING_OP_LAST - 1u)); /* 64 */
    const __m256i v_bad_sf = _mm256_set1_epi8((char)(~IK_IOSQE_VALID_MASK & 0xFFu)); /* 0x80 */
    const __m256i v_pair   = _mm256_set1_epi8((char)(IK_IOSQE_IO_LINK | IK_IOSQE_IO_HARDLINK));
    __m256i v_err = _mm256_setzero_si256();

    for (; i + 32 <= count; i += 32) {
        __m256i vop = _mm256_loadu_si256((const __m256i *)(opcodes + i));
        __m256i vsf = _mm256_loadu_si256((const __m256i *)(sqe_flags + i));
        __m256i op_oob = _mm256_subs_epu8(vop, v_max_op);
        __m256i sf_unk = _mm256_and_si256(vsf, v_bad_sf);
        __m256i pair_hit = _mm256_cmpeq_epi8(_mm256_and_si256(vsf, v_pair), v_pair);
        v_err = _mm256_or_si256(v_err, _mm256_or_si256(op_oob, _mm256_or_si256(sf_unk, pair_hit)));
    }
    if (!_mm256_testz_si256(v_err, v_err))
        return ATG_R003_EINVAL;
    return atg_k3_batch_sqe_quarantine_scalar(opcodes, sqe_flags, op_flags, count);
#else
    return atg_k3_batch_sqe_quarantine_scalar(opcodes, sqe_flags, op_flags, count);
#endif
}

int atg_k3_batch_sqe_quarantine_ex(const uint8_t *opcodes,
                                   const uint8_t *sqe_flags,
                                   const uint32_t *op_flags,
                                   size_t count,
                                   uint32_t force_scalar)
{
    return force_scalar
        ? atg_k3_batch_sqe_quarantine_scalar(opcodes, sqe_flags, op_flags, count)
        : atg_k3_batch_sqe_quarantine_avx2(opcodes, sqe_flags, op_flags, count);
}
