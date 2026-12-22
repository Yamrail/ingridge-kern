// SPDX-License-Identifier: MIT
//! Quarantined FFI bridge to C core `atg_cred_lsm_pipe.c` (`--features c-parity-ffi`).
#![allow(unsafe_code)]

use crate::S4Policy;

extern "C" {
    fn atg_s4_policy_fnv1a(pol: *const S4Policy) -> u64;
    fn atg_s4_k4_landlock_net_batch(
        pol: *const S4Policy,
        req_net_masks: *const u8,
        af_list: *const u16,
        count: usize,
        force_scalar: u32,
        verify_integrity: u32,
    ) -> i32;
    fn atg_s4_k5_commoncap_prctl_batch(
        pol: *const S4Policy,
        req_caps: *const u64,
        prctl_ops: *const u32,
        securebits: *const u32,
        new_privs_flags: *const u8,
        count: usize,
        force_scalar: u32,
        verify_integrity: u32,
    ) -> i32;
    fn atg_s4_k6_socket_gate_batch(
        pol: *const S4Policy,
        af_list: *const u16,
        type_flags_list: *const u32,
        sol_levels: *const u32,
        optnames: *const u32,
        count: usize,
        force_scalar: u32,
        verify_integrity: u32,
    ) -> i32;
    fn atg_s4_k7_landlock_fs_batch(
        pol: *const S4Policy,
        req_fs_masks: *const u32,
        count: usize,
        force_scalar: u32,
        verify_integrity: u32,
    ) -> i32;
    fn atg_s4_b0_k4_sequential(
        pol: *const S4Policy,
        req_net_masks: *const u8,
        af_list: *const u16,
        count: usize,
    ) -> i32;
    fn atg_s4_b0_k5_sequential(
        pol: *const S4Policy,
        req_caps: *const u64,
        prctl_ops: *const u32,
        securebits: *const u32,
        new_privs_flags: *const u8,
        count: usize,
    ) -> i32;
    fn atg_s4_b0_k6_sequential(
        pol: *const S4Policy,
        af_list: *const u16,
        type_flags_list: *const u32,
        sol_levels: *const u32,
        optnames: *const u32,
        count: usize,
    ) -> i32;
    fn atg_s4_b0_k7_sequential(
        pol: *const S4Policy,
        req_fs_masks: *const u32,
        count: usize,
    ) -> i32;
}

pub fn c_policy_fnv1a(pol: &S4Policy) -> u64 {
    unsafe { atg_s4_policy_fnv1a(pol) }
}

pub fn c_k4(pol: &S4Policy, m: &[u8], af: &[u16], force_scalar: bool) -> i32 {
    unsafe { atg_s4_k4_landlock_net_batch(pol, m.as_ptr(), af.as_ptr(), m.len(), u32::from(force_scalar), 1) }
}

pub fn c_b0_k4(pol: &S4Policy, m: &[u8], af: &[u16]) -> i32 {
    unsafe { atg_s4_b0_k4_sequential(pol, m.as_ptr(), af.as_ptr(), m.len()) }
}

pub fn c_k5(pol: &S4Policy, caps: &[u64], ops: &[u32], sb: &[u32], np: &[u8], force_scalar: bool) -> i32 {
    unsafe {
        atg_s4_k5_commoncap_prctl_batch(
            pol, caps.as_ptr(), ops.as_ptr(), sb.as_ptr(), np.as_ptr(), caps.len(), u32::from(force_scalar), 1,
        )
    }
}

pub fn c_b0_k5(pol: &S4Policy, caps: &[u64], ops: &[u32], sb: &[u32], np: &[u8]) -> i32 {
    unsafe { atg_s4_b0_k5_sequential(pol, caps.as_ptr(), ops.as_ptr(), sb.as_ptr(), np.as_ptr(), caps.len()) }
}

pub fn c_k6(pol: &S4Policy, af: &[u16], tf: &[u32], lvl: &[u32], opt: &[u32], force_scalar: bool) -> i32 {
    unsafe {
        atg_s4_k6_socket_gate_batch(
            pol, af.as_ptr(), tf.as_ptr(), lvl.as_ptr(), opt.as_ptr(), af.len(), u32::from(force_scalar), 1,
        )
    }
}

pub fn c_b0_k6(pol: &S4Policy, af: &[u16], tf: &[u32], lvl: &[u32], opt: &[u32]) -> i32 {
    unsafe { atg_s4_b0_k6_sequential(pol, af.as_ptr(), tf.as_ptr(), lvl.as_ptr(), opt.as_ptr(), af.len()) }
}

pub fn c_k7(pol: &S4Policy, fs: &[u32], force_scalar: bool) -> i32 {
    unsafe { atg_s4_k7_landlock_fs_batch(pol, fs.as_ptr(), fs.len(), u32::from(force_scalar), 1) }
}

pub fn c_b0_k7(pol: &S4Policy, fs: &[u32]) -> i32 {
    unsafe { atg_s4_b0_k7_sequential(pol, fs.as_ptr(), fs.len()) }
}
