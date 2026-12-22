/* SPDX-License-Identifier: MIT */
/* Ingridge Kern R002.5 — Pure C Compose_V2 with Compact 32 KiB LUT & 7.4.0 Native Output Expansion. */
#include "atg_open_flags_core.h"

static inline u32 atg_project_open_14bit(u64 flags)
{
    u32 idx = (u32)(flags & IK_O_ACCMODE);
    idx |= ((flags & IK_O_CREAT)         != 0ULL) ? (1u << 2)  : 0u;
    idx |= ((flags & IK_O_EXCL)          != 0ULL) ? (1u << 3)  : 0u;
    idx |= ((flags & IK_O_TRUNC)         != 0ULL) ? (1u << 4)  : 0u;
    idx |= ((flags & IK_O_DIRECTORY)     != 0ULL) ? (1u << 5)  : 0u;
    idx |= ((flags & IK___O_TMPFILE)     != 0ULL) ? (1u << 6)  : 0u;
    idx |= ((flags & IK_O_PATH)          != 0ULL) ? (1u << 7)  : 0u;
    idx |= ((flags & IK_OPENAT2_REGULAR) != 0ULL) ? (1u << 8)  : 0u;
    idx |= ((flags & IK_O_APPEND)        != 0ULL) ? (1u << 9)  : 0u;
    idx |= ((flags & IK_O_NOFOLLOW)      != 0ULL) ? (1u << 10) : 0u;
    idx |= ((flags & IK_O_EMPTYPATH)     != 0ULL) ? (1u << 11) : 0u;
    idx |= ((flags & IK___O_SYNC)        != 0ULL) ? (1u << 12) : 0u;
    idx |= ((flags & ATG_NON_OPATH_OTHER_MASK) != 0ULL) ? (1u << 13) : 0u;
    return idx;
}

static inline void atg_zero_out(struct atg_open_flags_out *out)
{
    out->open_flag = 0u;
    out->mode = 0u;
    out->acc_mode = 0u;
    out->intent = 0u;
    out->lookup_flags = 0u;
}

/* Version-independent compact bits -> exact kernel 7.4.0 u32 constants */
static inline u32 atg_expand_acc_mode(u16 ow)
{
    u32 m = 0u;
    if (ow & ATG_OA_READ)   m |= IK_MAY_READ;
    if (ow & ATG_OA_WRITE)  m |= IK_MAY_WRITE;
    if (ow & ATG_OA_APPEND) m |= IK_MAY_APPEND;
    return m;
}

static inline u32 atg_expand_intent(u16 ow)
{
    u32 it = 0u;
    if (ow & ATG_OI_OPEN)   it |= IK_LOOKUP_OPEN;
    if (ow & ATG_OI_CREATE) it |= IK_LOOKUP_CREATE;
    if (ow & ATG_OI_EXCL)   it |= IK_LOOKUP_EXCL;
    return it;
}

static inline u32 atg_expand_lookup_flags(u16 ow, u8 rb)
{
    u32 lf = 0u;
    if (ow & ATG_OL_FOLLOW)       lf |= IK_LOOKUP_FOLLOW;
    if (ow & ATG_OL_DIRECTORY)    lf |= IK_LOOKUP_DIRECTORY;
    if (ow & ATG_OL_EMPTY)        lf |= IK_LOOKUP_EMPTY;
    if (rb & ATG_RM_IS_CACHED)    lf |= IK_LOOKUP_CACHED;
    if (rb & ATG_RL_NO_XDEV)      lf |= IK_LOOKUP_NO_XDEV;
    if (rb & ATG_RL_NO_MAGICLINKS) lf |= IK_LOOKUP_NO_MAGICLINKS;
    if (rb & ATG_RL_NO_SYMLINKS)  lf |= IK_LOOKUP_NO_SYMLINKS;
    if (rb & ATG_RL_BENEATH)      lf |= IK_LOOKUP_BENEATH;
    if (rb & ATG_RL_IN_ROOT)      lf |= IK_LOOKUP_IN_ROOT;
    return lf;
}

u64 atg_compute_lut_fnv1a_64(const u16 *open_lut, const u8 *resolve_lut)
{
    u64 h = 0xcbf29ce484222325ULL;
    const u64 prime = 0x100000001b3ULL;
    u32 i;

    if (!open_lut || !resolve_lut)
        return 0ULL;

    for (i = 0; i < ATG_OPEN_LUT_SIZE; i++) {
        u16 w = open_lut[i];
        h ^= (u64)(w & 0xFFu);
        h *= prime;
        h ^= (u64)((w >> 8) & 0xFFu);
        h *= prime;
    }
    for (i = 0; i < ATG_RESOLVE_LUT_SIZE; i++) {
        h ^= (u64)resolve_lut[i];
        h *= prime;
    }
    return h;
}

int atg_verify_builtin_lut_integrity(void)
{
    u64 actual = atg_compute_lut_fnv1a_64(ATG_OPEN_FLAG_LUT_V2_COMPACT,
                                          ATG_RESOLVE_LUT_V2_COMPACT);
    return (actual == ATG_LUT_GOLDEN_FNV1A_64) ? 0 : IK_EINVAL_NEG;
}

int atg_build_open_flags_v2_with_lut(const struct atg_open_how *how,
                                     struct atg_open_flags_out *out,
                                     const u16 *open_lut,
                                     const u8 *resolve_lut,
                                     u64 expected_fnv1a_or_zero)
{
    u64 flags;
    u64 resolve;
    u64 mode;
    u8 rb;
    u16 ow;
    u32 op_mode;
    u64 norm_flags;

    if (!how || !out || !open_lut || !resolve_lut)
        return IK_EINVAL_NEG;

    atg_zero_out(out);

    if (expected_fnv1a_or_zero != 0ULL) {
        if (atg_compute_lut_fnv1a_64(open_lut, resolve_lut) != expected_fnv1a_or_zero)
            return IK_EINVAL_NEG;
    }

    flags = how->flags & ~(u64)IK_O_CLOEXEC;
    resolve = how->resolve;
    mode = how->mode;

    /* Stage 0: Fail-Closed UAPI unknown-bit guard */
    if ((flags & ~ATG_VALID_OPENAT2_FLAGS) != 0ULL)
        return IK_EINVAL_NEG;
    if ((resolve & ~ATG_VALID_RESOLVE_FLAGS) != 0ULL)
        return IK_EINVAL_NEG;

    /* Stage 1a: Resolve LUT mutual-exclusion check (-EINVAL) */
    rb = resolve_lut[(u32)resolve];
    if ((rb & ATG_RM_ERR_EINVAL) != 0u)
        return IK_EINVAL_NEG;

    /* Stage 1b: Open LUT fetch + mode validity/normalization (-EINVAL) */
    ow = open_lut[atg_project_open_14bit(flags)];
    if ((ow & ATG_OM_WILL_CREATE) != 0u) {
        if ((mode & ~(u64)IK_S_IALLUGO) != 0ULL)
            return IK_EINVAL_NEG;
        if ((ow & ATG_OM_IS_MKDIR) != 0u)
            op_mode = ((u32)mode & (IK_S_IRWXUGO | IK_S_ISVTX)) | IK_S_IFDIR;
        else
            op_mode = (u32)mode | IK_S_IFREG;
    } else {
        if (mode != 0ULL)
            return IK_EINVAL_NEG;
        op_mode = 0u;
    }

    /* Stage 2: Open LUT semantic validity (-EINVAL precedes RESOLVE_CACHED -EAGAIN) */
    if ((ow & ATG_OM_ERR_EINVAL) != 0u)
        return IK_EINVAL_NEG;

    /* Stage 3: Cross-table constraint (RESOLVE_CACHED x create/trunc/tmpfile -> -EAGAIN) */
    if (((rb & ATG_RM_IS_CACHED) != 0u) && ((ow & ATG_OM_FORBID_CACHED) != 0u))
        return IK_EAGAIN_NEG;

    norm_flags = flags;
    if ((ow & ATG_OM_SET_DSYNC) != 0u)
        norm_flags |= (u64)IK_O_DSYNC;
    if ((ow & ATG_OM_TRANSLATE_REGULAR) != 0u) {
        norm_flags &= ~IK_OPENAT2_REGULAR;
        norm_flags |= (u64)IK___O_REGULAR;
    }

    out->open_flag = (u32)norm_flags;
    out->mode = op_mode;
    out->acc_mode = atg_expand_acc_mode(ow);
    out->intent = atg_expand_intent(ow);
    out->lookup_flags = atg_expand_lookup_flags(ow, rb);
    return 0;
}

int atg_build_open_flags_v2(const struct atg_open_how *how,
                            struct atg_open_flags_out *out)
{
    return atg_build_open_flags_v2_with_lut(how, out,
                                            ATG_OPEN_FLAG_LUT_V2_COMPACT,
                                            ATG_RESOLVE_LUT_V2_COMPACT,
                                            0ULL);
}
