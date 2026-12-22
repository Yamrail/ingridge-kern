/* SPDX-License-Identifier: MIT */
/* Ingridge Kern R002.5 — Pure C Core (Compact 32 KiB LUT + 7.4.0 ABI Expansion + FNV-1a Integrity). */
#ifndef ATG_OPEN_FLAGS_CORE_H
#define ATG_OPEN_FLAGS_CORE_H

#include "atg_open_flags_lut.h"
#include "../abi/abi_constants_7_4_0.h"

#define ATG_VALID_OPEN_FLAGS ( \
    (u64)IK_O_ACCMODE | IK_O_CREAT | IK_O_EXCL | IK_O_TRUNC | IK_O_APPEND | \
    IK_O_NONBLOCK | IK_O_DSYNC | IK_O_DIRECT | IK_O_DIRECTORY | IK_O_NOFOLLOW | \
    IK_O_CLOEXEC | IK___O_SYNC | IK_O_PATH | IK___O_TMPFILE | IK_O_EMPTYPATH)

#define ATG_VALID_OPENAT2_FLAGS (ATG_VALID_OPEN_FLAGS | IK_OPENAT2_REGULAR)

#define ATG_NON_OPATH_OTHER_MASK (ATG_VALID_OPENAT2_FLAGS & ~( \
    (u64)IK_O_ACCMODE | IK_O_CREAT | IK_O_EXCL | IK_O_TRUNC | IK_O_DIRECTORY | \
    IK___O_TMPFILE | IK_O_PATH | IK_OPENAT2_REGULAR | IK_O_APPEND | \
    IK_O_NOFOLLOW | IK_O_EMPTYPATH | IK___O_SYNC | IK_O_CLOEXEC))

#define ATG_VALID_RESOLVE_FLAGS 0x3FULL

struct atg_open_how {
    u64 flags;
    u64 mode;
    u64 resolve;
};

struct atg_open_flags_out {
    u32 open_flag;
    u32 mode;
    u32 acc_mode;
    u32 intent;
    u32 lookup_flags;
};

/* Computes FNV-1a 64-bit checksum over compact Open + Resolve LUTs. */
u64 atg_compute_lut_fnv1a_64(const u16 *open_lut, const u8 *resolve_lut);

/* Returns 0 if built-in compact LUT matches ATG_LUT_GOLDEN_FNV1A_64, else IK_EINVAL_NEG. */
int atg_verify_builtin_lut_integrity(void);

/* Hot-path zero-alloc Compose_V2 using caller-supplied LUT pointers (for D5 fault injection). */
int atg_build_open_flags_v2_with_lut(const struct atg_open_how *how,
                                     struct atg_open_flags_out *out,
                                     const u16 *open_lut,
                                     const u8 *resolve_lut,
                                     u64 expected_fnv1a_or_zero);

/* Hot-path zero-alloc Compose_V2 using built-in compact LUT (0 heap allocations guaranteed). */
int atg_build_open_flags_v2(const struct atg_open_how *how,
                            struct atg_open_flags_out *out);

#endif /* ATG_OPEN_FLAGS_CORE_H */
