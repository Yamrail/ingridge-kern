// SPDX-License-Identifier: MIT
//! Ingridge Kern R004 — Safe Rust S4 (Landlock / Commoncap / Net Socket) Policy Pipe.
//! Zero external dependencies; `#![forbid(unsafe_code)]` public API.
#![cfg_attr(not(feature = "c-parity-ffi"), forbid(unsafe_code))]

#[path = "../../../abi/abi_constants_7_4_0_r004.rs"]
pub mod abi;

#[cfg(feature = "c-parity-ffi")]
pub mod ffi_c_bridge;

pub const PRCTL_BIT_GET_KEEPCAPS: u32 = 1 << 0;
pub const PRCTL_BIT_SET_KEEPCAPS: u32 = 1 << 1;
pub const PRCTL_BIT_CAPBSET_READ: u32 = 1 << 2;
pub const PRCTL_BIT_CAPBSET_DROP: u32 = 1 << 3;
pub const PRCTL_BIT_GET_SECUREBITS: u32 = 1 << 4;
pub const PRCTL_BIT_SET_SECUREBITS: u32 = 1 << 5;
pub const PRCTL_BIT_SET_NO_NEW_PRIVS: u32 = 1 << 6;
pub const PRCTL_BIT_GET_NO_NEW_PRIVS: u32 = 1 << 7;
pub const PRCTL_BIT_CAP_AMBIENT: u32 = 1 << 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S4Error {
    InvalidInput,
    AccessDenied,
    Backpressure,
    OutOfMemory,
}

impl S4Error {
    pub const fn to_errno(self) -> i32 {
        match self {
            S4Error::InvalidInput => -22,
            S4Error::AccessDenied => -13,
            S4Error::Backpressure => -11,
            S4Error::OutOfMemory => -12,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S4Policy {
    pub epoch: u64,
    pub cap_allowed_mask: u64,
    pub cap_forbidden_mask: u64,
    pub af_allowed_mask: u64,
    pub so_opt_allowed_lo: u64,
    pub so_opt_allowed_hi: u64,
    pub prctl_allowed_ops_mask: u32,
    pub securebits_allowed_mask: u32,
    pub landlock_fs_allowed: u32,
    pub landlock_fs_forbidden: u32,
    pub sock_flags_allowed_mask: u32,
    pub sock_type_allowed_mask: u16,
    pub landlock_net_allowed: u8,
    pub landlock_net_forbidden: u8,
    pub allow_new_privs: u8,
    pub pad: [u8; 7],
    pub policy_fnv1a: u64,
}

fn fnv_mix_u64(h: &mut u64, v: u64) {
    for i in 0..8 {
        *h ^= (v >> (i * 8)) & 0xFF;
        *h = h.wrapping_mul(0x100000001b3);
    }
}

impl S4Policy {
    pub fn compute_fnv1a(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        fnv_mix_u64(&mut h, self.epoch);
        fnv_mix_u64(&mut h, self.cap_allowed_mask);
        fnv_mix_u64(&mut h, self.cap_forbidden_mask);
        fnv_mix_u64(&mut h, self.af_allowed_mask);
        fnv_mix_u64(&mut h, self.so_opt_allowed_lo);
        fnv_mix_u64(&mut h, self.so_opt_allowed_hi);
        fnv_mix_u64(
            &mut h,
            ((self.prctl_allowed_ops_mask as u64) << 32) | (self.securebits_allowed_mask as u64),
        );
        fnv_mix_u64(
            &mut h,
            ((self.landlock_fs_allowed as u64) << 32) | (self.landlock_fs_forbidden as u64),
        );
        fnv_mix_u64(
            &mut h,
            ((self.sock_flags_allowed_mask as u64) << 32)
                | ((self.sock_type_allowed_mask as u64) << 16)
                | ((self.landlock_net_allowed as u64) << 8)
                | (self.landlock_net_forbidden as u64),
        );
        fnv_mix_u64(&mut h, self.allow_new_privs as u64);
        h
    }

    pub fn default_sealed(epoch: u64) -> Self {
        let mut pol = Self {
            epoch,
            cap_allowed_mask: 0x0000_0000_0000_04FF & abi::CAP_VALID_MASK_64,
            cap_forbidden_mask: (1u64 << 21) | (1u64 << 16),
            af_allowed_mask: (1u64 << abi::AF_UNIX)
                | (1u64 << abi::AF_INET)
                | (1u64 << abi::AF_INET6),
            so_opt_allowed_lo: (1u64 << abi::SO_REUSEADDR)
                | (1u64 << abi::SO_KEEPALIVE)
                | (1u64 << abi::SO_SNDBUF)
                | (1u64 << abi::SO_RCVBUF)
                | (1u64 << abi::SO_REUSEPORT)
                | (1u64 << abi::SO_RCVTIMEO_OLD)
                | (1u64 << abi::SO_SNDTIMEO_OLD)
                | (1u64 << abi::SO_ERROR)
                | (1u64 << abi::SO_TYPE),
            so_opt_allowed_hi: 0,
            prctl_allowed_ops_mask: PRCTL_BIT_GET_KEEPCAPS
                | PRCTL_BIT_CAPBSET_READ
                | PRCTL_BIT_GET_SECUREBITS
                | PRCTL_BIT_SET_NO_NEW_PRIVS
                | PRCTL_BIT_GET_NO_NEW_PRIVS,
            securebits_allowed_mask: 0x3F,
            landlock_fs_allowed: (abi::LANDLOCK_ACCESS_FS_ALL as u32) & 0x00FFF,
            landlock_fs_forbidden: (1u32 << 12) | (1u32 << 13),
            sock_flags_allowed_mask: abi::SOCK_CLOEXEC | abi::SOCK_NONBLOCK,
            sock_type_allowed_mask: ((1u32 << abi::SOCK_STREAM) | (1u32 << abi::SOCK_DGRAM)) as u16,
            landlock_net_allowed: (abi::LANDLOCK_ACCESS_NET_BIND_TCP
                | abi::LANDLOCK_ACCESS_NET_CONNECT_TCP) as u8,
            landlock_net_forbidden: abi::LANDLOCK_ACCESS_NET_BIND_UDP as u8,
            allow_new_privs: 0,
            pad: [0; 7],
            policy_fnv1a: 0,
        };
        pol.policy_fnv1a = pol.compute_fnv1a();
        pol
    }

    pub fn verify(&self) -> Result<(), S4Error> {
        if (self.cap_allowed_mask & !abi::CAP_VALID_MASK_64) != 0 {
            return Err(S4Error::InvalidInput);
        }
        if (self.landlock_net_allowed & !(abi::LANDLOCK_ACCESS_NET_ALL as u8)) != 0 {
            return Err(S4Error::InvalidInput);
        }
        if (self.landlock_fs_allowed & !(abi::LANDLOCK_ACCESS_FS_ALL as u32)) != 0 {
            return Err(S4Error::InvalidInput);
        }
        if self.compute_fnv1a() != self.policy_fnv1a {
            return Err(S4Error::InvalidInput);
        }
        Ok(())
    }
}

fn prctl_op_to_bit(op: u32) -> u32 {
    match op {
        abi::PR_GET_KEEPCAPS => PRCTL_BIT_GET_KEEPCAPS,
        abi::PR_SET_KEEPCAPS => PRCTL_BIT_SET_KEEPCAPS,
        abi::PR_CAPBSET_READ => PRCTL_BIT_CAPBSET_READ,
        abi::PR_CAPBSET_DROP => PRCTL_BIT_CAPBSET_DROP,
        abi::PR_GET_SECUREBITS => PRCTL_BIT_GET_SECUREBITS,
        abi::PR_SET_SECUREBITS => PRCTL_BIT_SET_SECUREBITS,
        abi::PR_SET_NO_NEW_PRIVS => PRCTL_BIT_SET_NO_NEW_PRIVS,
        abi::PR_GET_NO_NEW_PRIVS => PRCTL_BIT_GET_NO_NEW_PRIVS,
        abi::PR_CAP_AMBIENT => PRCTL_BIT_CAP_AMBIENT,
        _ => 0,
    }
}

pub fn k4_landlock_net_batch(
    pol: &S4Policy,
    req_net_masks: &[u8],
    af_list: &[u16],
    verify_integrity: bool,
) -> Result<(), S4Error> {
    if req_net_masks.len() != af_list.len() {
        return Err(S4Error::InvalidInput);
    }
    if verify_integrity {
        pol.verify()?;
    }
    let net_all = abi::LANDLOCK_ACCESS_NET_ALL as u8;
    let disallow = (!pol.landlock_net_allowed) | pol.landlock_net_forbidden;
    let mut inv = 0u32;
    let mut den = 0u32;
    for (&m, &af) in req_net_masks.iter().zip(af_list.iter()) {
        inv |= u32::from(m & !net_all) | u32::from(u32::from(af) >= abi::AF_MAX);
        let safe_af = if u32::from(af) < abi::AF_MAX { af } else { 0 };
        den |= (((pol.af_allowed_mask >> safe_af) & 1) as u32 ^ 1) | u32::from(m & disallow);
    }
    if inv != 0 {
        Err(S4Error::InvalidInput)
    } else if den != 0 {
        Err(S4Error::AccessDenied)
    } else {
        Ok(())
    }
}

pub fn k5_commoncap_prctl_batch(
    pol: &S4Policy,
    req_caps: &[u64],
    prctl_ops: &[u32],
    securebits: &[u32],
    new_privs_flags: &[u8],
    verify_integrity: bool,
) -> Result<(), S4Error> {
    let n = req_caps.len();
    if prctl_ops.len() != n || securebits.len() != n || new_privs_flags.len() != n {
        return Err(S4Error::InvalidInput);
    }
    if verify_integrity {
        pol.verify()?;
    }
    let cap_disallow = (!pol.cap_allowed_mask) | pol.cap_forbidden_mask;
    let sb_disallow = !pol.securebits_allowed_mask;
    let mut inv = 0u64;
    let mut den = 0u64;
    for i in 0..n {
        let c = req_caps[i];
        let op_bit = prctl_op_to_bit(prctl_ops[i]);
        inv |= (c & !abi::CAP_VALID_MASK_64) | u64::from(op_bit == 0);
        den |= (c & cap_disallow)
            | u64::from((op_bit & pol.prctl_allowed_ops_mask) == 0)
            | u64::from(securebits[i] & sb_disallow)
            | u64::from(new_privs_flags[i] != 0 && pol.allow_new_privs == 0);
    }
    if inv != 0 {
        Err(S4Error::InvalidInput)
    } else if den != 0 {
        Err(S4Error::AccessDenied)
    } else {
        Ok(())
    }
}

pub fn k6_socket_gate_batch(
    pol: &S4Policy,
    af_list: &[u16],
    type_flags_list: &[u32],
    sol_levels: &[u32],
    optnames: &[u32],
    verify_integrity: bool,
) -> Result<(), S4Error> {
    let n = af_list.len();
    if type_flags_list.len() != n || sol_levels.len() != n || optnames.len() != n {
        return Err(S4Error::InvalidInput);
    }
    if verify_integrity {
        pol.verify()?;
    }
    let fl_valid = abi::SOCK_CLOEXEC | abi::SOCK_NONBLOCK;
    let fl_disallow = !pol.sock_flags_allowed_mask;
    let mut inv = 0u32;
    let mut den = 0u32;
    for i in 0..n {
        let af = af_list[i];
        let tf = type_flags_list[i];
        let lvl = sol_levels[i];
        let opt = optnames[i];
        let stype = tf & abi::SOCK_TYPE_MASK;
        let sflags = tf & !abi::SOCK_TYPE_MASK;

        inv |= u32::from(u32::from(af) >= abi::AF_MAX)
            | u32::from((sflags & !fl_valid) != 0)
            | u32::from(lvl == abi::SOL_SOCKET && opt >= 128);

        let safe_af = if u32::from(af) < abi::AF_MAX { af } else { 0 };
        let af_den = (((pol.af_allowed_mask >> safe_af) & 1) as u32) ^ 1;
        let st_den = (u32::from(pol.sock_type_allowed_mask >> stype) & 1) ^ 1;
        let fl_den = u32::from((sflags & fl_disallow) != 0);
        let opt_den = if lvl == abi::SOL_SOCKET {
            let safe_opt = if opt < 128 { opt } else { 0 };
            let w = if safe_opt < 64 {
                pol.so_opt_allowed_lo
            } else {
                pol.so_opt_allowed_hi
            };
            (((w >> (safe_opt & 63)) & 1) as u32) ^ 1
        } else if lvl != 0 {
            1
        } else {
            0
        };
        den |= af_den | st_den | fl_den | opt_den;
    }
    if inv != 0 {
        Err(S4Error::InvalidInput)
    } else if den != 0 {
        Err(S4Error::AccessDenied)
    } else {
        Ok(())
    }
}

pub fn k7_landlock_fs_batch(
    pol: &S4Policy,
    req_fs_masks: &[u32],
    verify_integrity: bool,
) -> Result<(), S4Error> {
    if verify_integrity {
        pol.verify()?;
    }
    let fs_all = abi::LANDLOCK_ACCESS_FS_ALL as u32;
    let mut inv = 0u32;
    let mut den = 0u32;
    for &s in req_fs_masks {
        inv |= s & !fs_all;
        den |= (s & !pol.landlock_fs_allowed) | (s & pol.landlock_fs_forbidden);
    }
    if inv != 0 {
        Err(S4Error::InvalidInput)
    } else if den != 0 {
        Err(S4Error::AccessDenied)
    } else {
        Ok(())
    }
}
