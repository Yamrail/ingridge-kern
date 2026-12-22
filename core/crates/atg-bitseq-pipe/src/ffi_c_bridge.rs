// SPDX-License-Identifier: MIT
//! Quarantined FFI bridge to C core `atg_bitseq_pipe.c` (only enabled with `--features c-parity-ffi`).
#![allow(unsafe_code)]

use crate::Utf8Mode;

extern "C" {
    fn atg_r003_golden_fnv1a() -> u64;
    fn atg_r003_verify_builtin_tables() -> i32;
    fn atg_k1_validate_scalar(buf: *const u8, len: usize, mode: u32) -> i32;
    fn atg_k1_validate_avx2(buf: *const u8, len: usize, mode: u32) -> i32;
    fn atg_k2_bitmap_quarantine_canon(
        subject: *const u64,
        allowed: *const u64,
        forbidden: *const u64,
        n_bits: usize,
    ) -> i32;
    fn atg_k3_batch_sqe_quarantine_ex(
        opcodes: *const u8,
        sqe_flags: *const u8,
        op_flags: *const u32,
        count: usize,
        force_scalar: u32,
    ) -> i32;
}

pub fn c_golden_fnv1a() -> u64 {
    unsafe { atg_r003_golden_fnv1a() }
}

pub fn c_verify_tables() -> i32 {
    unsafe { atg_r003_verify_builtin_tables() }
}

pub fn c_k1_scalar(buf: &[u8], mode: Utf8Mode) -> i32 {
    unsafe { atg_k1_validate_scalar(buf.as_ptr(), buf.len(), mode as u32) }
}

pub fn c_k1_avx2(buf: &[u8], mode: Utf8Mode) -> i32 {
    unsafe { atg_k1_validate_avx2(buf.as_ptr(), buf.len(), mode as u32) }
}

pub fn c_k2_canon(subject: &[u64], allowed: &[u64], forbidden: &[u64], n_bits: usize) -> i32 {
    unsafe {
        atg_k2_bitmap_quarantine_canon(
            subject.as_ptr(),
            allowed.as_ptr(),
            forbidden.as_ptr(),
            n_bits,
        )
    }
}

pub fn c_k3_batch(opcodes: &[u8], sqe_flags: &[u8], op_flags: &[u32], force_scalar: bool) -> i32 {
    unsafe {
        atg_k3_batch_sqe_quarantine_ex(
            opcodes.as_ptr(),
            sqe_flags.as_ptr(),
            op_flags.as_ptr(),
            opcodes.len(),
            u32::from(force_scalar),
        )
    }
}
