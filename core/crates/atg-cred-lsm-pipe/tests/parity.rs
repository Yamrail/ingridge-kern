// SPDX-License-Identifier: MIT
use atg_cred_lsm_pipe::{
    abi, k4_landlock_net_batch, k5_commoncap_prctl_batch, k6_socket_gate_batch,
    k7_landlock_fs_batch, S4Policy,
};

#[cfg(feature = "c-parity-ffi")]
fn xorshift64(s: &mut u64) -> u64 {
    let mut x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    x
}

#[test]
fn test_s4_safe_rust_basic() {
    let pol = S4Policy::default_sealed(1);
    assert!(pol.verify().is_ok());
    assert!(k4_landlock_net_batch(&pol, &[0x3], &[abi::AF_INET as u16], true).is_ok());
    assert!(k4_landlock_net_batch(&pol, &[0x10], &[abi::AF_INET as u16], true).is_err());
    assert!(k5_commoncap_prctl_batch(&pol, &[0xFF], &[abi::PR_GET_KEEPCAPS], &[0x1], &[0], true).is_ok());
    assert!(k5_commoncap_prctl_batch(&pol, &[1u64 << 41], &[abi::PR_GET_KEEPCAPS], &[0], &[0], true).is_err());
    assert!(k6_socket_gate_batch(
        &pol,
        &[abi::AF_INET as u16],
        &[abi::SOCK_STREAM | abi::SOCK_CLOEXEC],
        &[abi::SOL_SOCKET],
        &[abi::SO_REUSEADDR],
        true
    ).is_ok());
    assert!(k7_landlock_fs_batch(&pol, &[0x0FFF], true).is_ok());
    assert!(k7_landlock_fs_batch(&pol, &[0x20000], true).is_err());
}

#[cfg(feature = "c-parity-ffi")]
#[test]
fn test_s4_rust_vs_c_vs_b0_parity_200k() {
    use atg_cred_lsm_pipe::ffi_c_bridge as c;
    let pol = S4Policy::default_sealed(7);
    assert_eq!(pol.policy_fnv1a, c::c_policy_fnv1a(&pol));

    let mut rng = 0x2026_1222_5444_0001u64;
    let prctl_pool = [
        abi::PR_GET_KEEPCAPS, abi::PR_SET_KEEPCAPS, abi::PR_CAPBSET_READ,
        abi::PR_CAPBSET_DROP, abi::PR_GET_SECUREBITS, abi::PR_SET_SECUREBITS,
        abi::PR_SET_NO_NEW_PRIVS, abi::PR_GET_NO_NEW_PRIVS, abi::PR_CAP_AMBIENT, 99u32,
    ];

    for _ in 0..50_000u64 {
        let m = [(xorshift64(&mut rng) & 0x1F) as u8; 4];
        let af = [(xorshift64(&mut rng) % 50) as u16; 4];
        let r_rs = k4_landlock_net_batch(&pol, &m, &af, true).map_or_else(|e| e.to_errno(), |_| 0);
        assert_eq!(r_rs, c::c_k4(&pol, &m, &af, false));
        assert_eq!(r_rs, c::c_k4(&pol, &m, &af, true));
        assert_eq!(r_rs, c::c_b0_k4(&pol, &m, &af));
    }

    for _ in 0..50_000u64 {
        let caps = [xorshift64(&mut rng) & 0x3FF_FFFF_FFFFu64; 4];
        let ops = [prctl_pool[(xorshift64(&mut rng) as usize) % prctl_pool.len()]; 4];
        let sb = [(xorshift64(&mut rng) & 0xFF) as u32; 4];
        let np = [(xorshift64(&mut rng) & 1) as u8; 4];
        let r_rs = k5_commoncap_prctl_batch(&pol, &caps, &ops, &sb, &np, true)
            .map_or_else(|e| e.to_errno(), |_| 0);
        assert_eq!(r_rs, c::c_k5(&pol, &caps, &ops, &sb, &np, false));
        assert_eq!(r_rs, c::c_k5(&pol, &caps, &ops, &sb, &np, true));
        assert_eq!(r_rs, c::c_b0_k5(&pol, &caps, &ops, &sb, &np));
    }

    for _ in 0..50_000u64 {
        let af = [(xorshift64(&mut rng) % 50) as u16; 4];
        let v = xorshift64(&mut rng);
        let tf = [((v & 0xF) as u32) | if (v & 16) != 0 { abi::SOCK_CLOEXEC } else { 0 } | if (v & 32) != 0 { 0x100 } else { 0 }; 4];
        let lvl = [(v & 3) as u32; 4];
        let opt = [((v >> 8) % 140) as u32; 4];
        let r_rs = k6_socket_gate_batch(&pol, &af, &tf, &lvl, &opt, true)
            .map_or_else(|e| e.to_errno(), |_| 0);
        assert_eq!(r_rs, c::c_k6(&pol, &af, &tf, &lvl, &opt, false));
        assert_eq!(r_rs, c::c_k6(&pol, &af, &tf, &lvl, &opt, true));
        assert_eq!(r_rs, c::c_b0_k6(&pol, &af, &tf, &lvl, &opt));
    }

    for _ in 0..50_000u64 {
        let fs = [(xorshift64(&mut rng) & 0x3FFFF) as u32; 4];
        let r_rs = k7_landlock_fs_batch(&pol, &fs, true).map_or_else(|e| e.to_errno(), |_| 0);
        assert_eq!(r_rs, c::c_k7(&pol, &fs, false));
        assert_eq!(r_rs, c::c_k7(&pol, &fs, true));
        assert_eq!(r_rs, c::c_b0_k7(&pol, &fs));
    }
}
