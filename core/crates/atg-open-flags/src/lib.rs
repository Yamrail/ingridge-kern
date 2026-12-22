// SPDX-License-Identifier: MIT
//! Ingridge Kern R002.5 — Safe Rust Surface for ATG Open-Flags Verification.
//!
//! Safety architecture:
//! - Public API, ABI constants, compact 32 KiB LUT, and core evaluation are 100% safe Rust
//!   (`#![forbid(unsafe_code)]` when `c-parity-ffi` is not enabled).
//! - Any `unsafe` FFI to `c_core/` is strictly quarantined in `ffi_c_bridge.rs` under the
//!   opt-in `c-parity-ffi` feature for differential verification only.

#![cfg_attr(not(feature = "c-parity-ffi"), forbid(unsafe_code))]

pub mod abi_7_4_0;
pub mod lut;

#[cfg(feature = "c-parity-ffi")]
pub mod ffi_c_bridge;

use abi_7_4_0::*;
use lut::*;

pub const VALID_OPEN_FLAGS: u64 = O_ACCMODE
    | O_CREAT
    | O_EXCL
    | O_TRUNC
    | O_APPEND
    | O_NONBLOCK
    | O_DSYNC
    | O_DIRECT
    | O_DIRECTORY
    | O_NOFOLLOW
    | O_CLOEXEC
    | __O_SYNC
    | O_PATH
    | __O_TMPFILE
    | O_EMPTYPATH;

pub const VALID_OPENAT2_FLAGS: u64 = VALID_OPEN_FLAGS | OPENAT2_REGULAR;

pub const NON_OPATH_OTHER_MASK: u64 = VALID_OPENAT2_FLAGS
    & !(O_ACCMODE
        | O_CREAT
        | O_EXCL
        | O_TRUNC
        | O_DIRECTORY
        | __O_TMPFILE
        | O_PATH
        | OPENAT2_REGULAR
        | O_APPEND
        | O_NOFOLLOW
        | O_EMPTYPATH
        | __O_SYNC
        | O_CLOEXEC);

pub const VALID_RESOLVE_FLAGS: u64 = 0x3F;
pub const OPEN_LUT_SIZE: usize = 16_384;
pub const RESOLVE_LUT_SIZE: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenHow {
    pub flags: u64,
    pub mode: u64,
    pub resolve: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OpenFlagsOut {
    pub open_flag: u32,
    pub mode: u32,
    pub acc_mode: u32,
    pub intent: u32,
    pub lookup_flags: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenFlagsError {
    InvalidArgument,
    TryAgainCached,
    LutIntegrityViolation,
}

impl OpenFlagsError {
    #[inline]
    pub const fn to_errno(self) -> i32 {
        match self {
            OpenFlagsError::InvalidArgument | OpenFlagsError::LutIntegrityViolation => EINVAL_NEG,
            OpenFlagsError::TryAgainCached => EAGAIN_NEG,
        }
    }
}

#[inline(always)]
pub const fn project_open_14bit(flags: u64) -> usize {
    let mut idx = (flags & O_ACCMODE) as usize;
    if (flags & O_CREAT) != 0 { idx |= 1 << 2; }
    if (flags & O_EXCL) != 0 { idx |= 1 << 3; }
    if (flags & O_TRUNC) != 0 { idx |= 1 << 4; }
    if (flags & O_DIRECTORY) != 0 { idx |= 1 << 5; }
    if (flags & __O_TMPFILE) != 0 { idx |= 1 << 6; }
    if (flags & O_PATH) != 0 { idx |= 1 << 7; }
    if (flags & OPENAT2_REGULAR) != 0 { idx |= 1 << 8; }
    if (flags & O_APPEND) != 0 { idx |= 1 << 9; }
    if (flags & O_NOFOLLOW) != 0 { idx |= 1 << 10; }
    if (flags & O_EMPTYPATH) != 0 { idx |= 1 << 11; }
    if (flags & __O_SYNC) != 0 { idx |= 1 << 12; }
    if (flags & NON_OPATH_OTHER_MASK) != 0 { idx |= 1 << 13; }
    idx
}

#[inline(always)]
const fn expand_acc_mode(ow: u16) -> u32 {
    let mut m = 0u32;
    if (ow & OA_READ) != 0 { m |= MAY_READ; }
    if (ow & OA_WRITE) != 0 { m |= MAY_WRITE; }
    if (ow & OA_APPEND) != 0 { m |= MAY_APPEND; }
    m
}

#[inline(always)]
const fn expand_intent(ow: u16) -> u32 {
    let mut it = 0u32;
    if (ow & OI_OPEN) != 0 { it |= LOOKUP_OPEN; }
    if (ow & OI_CREATE) != 0 { it |= LOOKUP_CREATE; }
    if (ow & OI_EXCL) != 0 { it |= LOOKUP_EXCL; }
    it
}

#[inline(always)]
const fn expand_lookup_flags(ow: u16, rb: u8) -> u32 {
    let mut lf = 0u32;
    if (ow & OL_FOLLOW) != 0 { lf |= LOOKUP_FOLLOW; }
    if (ow & OL_DIRECTORY) != 0 { lf |= LOOKUP_DIRECTORY; }
    if (ow & OL_EMPTY) != 0 { lf |= LOOKUP_EMPTY; }
    if (rb & RM_IS_CACHED) != 0 { lf |= LOOKUP_CACHED; }
    if (rb & RL_NO_XDEV) != 0 { lf |= LOOKUP_NO_XDEV; }
    if (rb & RL_NO_MAGICLINKS) != 0 { lf |= LOOKUP_NO_MAGICLINKS; }
    if (rb & RL_NO_SYMLINKS) != 0 { lf |= LOOKUP_NO_SYMLINKS; }
    if (rb & RL_BENEATH) != 0 { lf |= LOOKUP_BENEATH; }
    if (rb & RL_IN_ROOT) != 0 { lf |= LOOKUP_IN_ROOT; }
    lf
}

/// Computes FNV-1a 64-bit checksum over the compact Open (32 KiB) + Resolve (64 B) LUTs.
pub fn compute_lut_fnv1a_64(open_lut: &[u16; OPEN_LUT_SIZE], resolve_lut: &[u8; RESOLVE_LUT_SIZE]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    for &w in open_lut.iter() {
        h ^= (w & 0xFF) as u64;
        h = h.wrapping_mul(PRIME);
        h ^= ((w >> 8) & 0xFF) as u64;
        h = h.wrapping_mul(PRIME);
    }
    for &b in resolve_lut.iter() {
        h ^= b as u64;
        h = h.wrapping_mul(PRIME);
    }
    h
}

/// Verifies built-in compact LUT integrity against the golden FNV-1a 64-bit checksum.
pub fn verify_builtin_lut_integrity() -> Result<(), OpenFlagsError> {
    if compute_lut_fnv1a_64(&ATG_OPEN_FLAG_LUT_V2_COMPACT, &ATG_RESOLVE_LUT_V2_COMPACT)
        == ATG_LUT_GOLDEN_FNV1A_64
    {
        Ok(())
    } else {
        Err(OpenFlagsError::LutIntegrityViolation)
    }
}

/// Zero-allocation Compose_V2 using caller-supplied LUTs (supports D5 integrity fault injection).
#[inline]
pub fn build_open_flags_v2_with_lut(
    how: &OpenHow,
    open_lut: &[u16; OPEN_LUT_SIZE],
    resolve_lut: &[u8; RESOLVE_LUT_SIZE],
    expected_fnv1a_or_zero: u64,
) -> Result<OpenFlagsOut, OpenFlagsError> {
    if expected_fnv1a_or_zero != 0
        && compute_lut_fnv1a_64(open_lut, resolve_lut) != expected_fnv1a_or_zero
    {
        return Err(OpenFlagsError::LutIntegrityViolation);
    }

    let flags = how.flags & !O_CLOEXEC;
    let resolve = how.resolve;
    let mode = how.mode;

    // Stage 0: Fail-Closed UAPI unknown-bit guard
    if (flags & !VALID_OPENAT2_FLAGS) != 0 {
        return Err(OpenFlagsError::InvalidArgument);
    }
    if (resolve & !VALID_RESOLVE_FLAGS) != 0 {
        return Err(OpenFlagsError::InvalidArgument);
    }

    // Stage 1a: Resolve LUT mutual-exclusion check (-EINVAL)
    let rb = resolve_lut[resolve as usize];
    if (rb & RM_ERR_EINVAL) != 0 {
        return Err(OpenFlagsError::InvalidArgument);
    }

    // Stage 1b: Open LUT fetch + mode validity/normalization (-EINVAL)
    let ow = open_lut[project_open_14bit(flags)];
    let op_mode = if (ow & OM_WILL_CREATE) != 0 {
        if (mode & !S_IALLUGO) != 0 {
            return Err(OpenFlagsError::InvalidArgument);
        }
        if (ow & OM_IS_MKDIR) != 0 {
            ((mode as u32) & (S_IRWXUGO | S_ISVTX)) | S_IFDIR
        } else {
            (mode as u32) | S_IFREG
        }
    } else {
        if mode != 0 {
            return Err(OpenFlagsError::InvalidArgument);
        }
        0u32
    };

    // Stage 2: Open LUT semantic validity (-EINVAL precedes RESOLVE_CACHED -EAGAIN)
    if (ow & OM_ERR_EINVAL) != 0 {
        return Err(OpenFlagsError::InvalidArgument);
    }

    // Stage 3: Cross-table constraint (RESOLVE_CACHED x create/trunc/tmpfile -> -EAGAIN)
    if (rb & RM_IS_CACHED) != 0 && (ow & OM_FORBID_CACHED) != 0 {
        return Err(OpenFlagsError::TryAgainCached);
    }

    let mut norm_flags = flags;
    if (ow & OM_SET_DSYNC) != 0 {
        norm_flags |= O_DSYNC;
    }
    if (ow & OM_TRANSLATE_REGULAR) != 0 {
        norm_flags &= !OPENAT2_REGULAR;
        norm_flags |= __O_REGULAR;
    }

    Ok(OpenFlagsOut {
        open_flag: norm_flags as u32,
        mode: op_mode,
        acc_mode: expand_acc_mode(ow),
        intent: expand_intent(ow),
        lookup_flags: expand_lookup_flags(ow, rb),
    })
}

/// Zero-allocation hot-path Compose_V2 using the built-in 32 KiB compact LUT.
#[inline]
pub fn build_open_flags_v2(how: &OpenHow) -> Result<OpenFlagsOut, OpenFlagsError> {
    build_open_flags_v2_with_lut(
        how,
        &ATG_OPEN_FLAG_LUT_V2_COMPACT,
        &ATG_RESOLVE_LUT_V2_COMPACT,
        0,
    )
}
