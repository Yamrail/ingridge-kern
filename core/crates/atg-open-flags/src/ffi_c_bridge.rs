// SPDX-License-Identifier: MIT
//! Quarantined FFI bridge to `c_core/atg_open_flags_core.c` (enabled only with `--features c-parity-ffi`).

use crate::{OpenFlagsError, OpenFlagsOut, OpenHow};

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct CAtgOpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct CAtgOpenFlagsOut {
    open_flag: u32,
    mode: u32,
    acc_mode: u32,
    intent: u32,
    lookup_flags: u32,
}

extern "C" {
    fn atg_build_open_flags_v2(how: *const CAtgOpenHow, out: *mut CAtgOpenFlagsOut) -> i32;
    fn atg_verify_builtin_lut_integrity() -> i32;
}

pub fn verify_c_builtin_lut_integrity() -> bool {
    // SAFETY: Pure read-only checksum over static const arrays in c_core.
    unsafe { atg_verify_builtin_lut_integrity() == 0 }
}

pub fn c_build_open_flags_v2(how: &OpenHow) -> Result<OpenFlagsOut, OpenFlagsError> {
    let c_how = CAtgOpenHow {
        flags: how.flags,
        mode: how.mode,
        resolve: how.resolve,
    };
    let mut c_out = CAtgOpenFlagsOut::default();
    // SAFETY: Both pointers are valid, properly aligned stack references for the call duration.
    let rc = unsafe { atg_build_open_flags_v2(&c_how, &mut c_out) };
    if rc == 0 {
        Ok(OpenFlagsOut {
            open_flag: c_out.open_flag,
            mode: c_out.mode,
            acc_mode: c_out.acc_mode,
            intent: c_out.intent,
            lookup_flags: c_out.lookup_flags,
        })
    } else if rc == crate::abi_7_4_0::EAGAIN_NEG {
        Err(OpenFlagsError::TryAgainCached)
    } else {
        Err(OpenFlagsError::InvalidArgument)
    }
}
