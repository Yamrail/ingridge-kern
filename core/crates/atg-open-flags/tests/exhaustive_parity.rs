// SPDX-License-Identifier: MIT
//! Exhaustive 4,194,309-state x 6-output differential verification (Rust Safe API vs Pure C Core)
//! plus Linux 7.4.0 ABI constant regression tests (AG1 remediation proof).

use atg_open_flags::abi_7_4_0::*;
use atg_open_flags::*;

#[cfg(feature = "c-parity-ffi")]
fn decode_14bit_to_flags(idx: usize) -> u64 {
    let mut f = (idx as u64) & O_ACCMODE;
    if (idx & (1 << 2)) != 0 { f |= O_CREAT; }
    if (idx & (1 << 3)) != 0 { f |= O_EXCL; }
    if (idx & (1 << 4)) != 0 { f |= O_TRUNC; }
    if (idx & (1 << 5)) != 0 { f |= O_DIRECTORY; }
    if (idx & (1 << 6)) != 0 { f |= __O_TMPFILE; }
    if (idx & (1 << 7)) != 0 { f |= O_PATH; }
    if (idx & (1 << 8)) != 0 { f |= OPENAT2_REGULAR; }
    if (idx & (1 << 9)) != 0 { f |= O_APPEND; }
    if (idx & (1 << 10)) != 0 { f |= O_NOFOLLOW; }
    if (idx & (1 << 11)) != 0 { f |= O_EMPTYPATH; }
    if (idx & (1 << 12)) != 0 { f |= __O_SYNC; }
    if (idx & (1 << 13)) != 0 { f |= O_NONBLOCK; }
    f
}

#[test]
fn test_ag1_7_4_0_abi_exact_constants() {
    // Verify exact Linux 7.4.0 LOOKUP_* bit positions (remediating AG1 shift/u16 overflow)
    assert_eq!(LOOKUP_FOLLOW, 1 << 0);
    assert_eq!(LOOKUP_DIRECTORY, 1 << 1);
    assert_eq!(LOOKUP_EMPTY, 1 << 3);
    assert_eq!(LOOKUP_CACHED, 1 << 9);
    assert_eq!(LOOKUP_OPEN, 1 << 16);
    assert_eq!(LOOKUP_CREATE, 1 << 17);
    assert_eq!(LOOKUP_EXCL, 1 << 18);
    assert_eq!(LOOKUP_NO_SYMLINKS, 1 << 24);
    assert_eq!(LOOKUP_NO_MAGICLINKS, 1 << 25);
    assert_eq!(LOOKUP_NO_XDEV, 1 << 26);
    assert_eq!(LOOKUP_BENEATH, 1 << 27);
    assert_eq!(LOOKUP_IN_ROOT, 1 << 28);

    // Verify O_CREAT | O_EXCL produces full 32-bit intent (0x70000), not truncated u16!
    let how = OpenHow {
        flags: O_RDWR | O_CREAT | O_EXCL,
        mode: 0o644,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    let out = build_open_flags_v2(&how).expect("valid open_how");
    assert_eq!(out.intent, LOOKUP_OPEN | LOOKUP_CREATE | LOOKUP_EXCL);
    assert_eq!(out.intent, 0x0007_0000);
    // O_CREAT | O_EXCL clears LOOKUP_FOLLOW per POSIX/Linux semantics
    assert_eq!(out.lookup_flags, LOOKUP_BENEATH | LOOKUP_NO_SYMLINKS);
    assert_eq!(out.lookup_flags, 0x0900_0000);
    // Plain O_RDONLY sets LOOKUP_FOLLOW
    let out_ro = build_open_flags_v2(&OpenHow {
        flags: O_RDONLY,
        mode: 0,
        resolve: RESOLVE_IN_ROOT | RESOLVE_CACHED,
    }).expect("valid O_RDONLY");
    assert_eq!(out_ro.lookup_flags, LOOKUP_FOLLOW | LOOKUP_IN_ROOT | LOOKUP_CACHED);
    assert_eq!(out_ro.lookup_flags, 0x1000_0201);
    assert_eq!(out.acc_mode, MAY_READ | MAY_WRITE);
    assert_eq!(out.mode, 0o100644);
}

#[test]
fn test_compact_lut_footprint_and_fnv1a_integrity() {
    assert_eq!(std::mem::size_of_val(&lut::ATG_OPEN_FLAG_LUT_V2_COMPACT), 32_768);
    assert_eq!(std::mem::size_of_val(&lut::ATG_RESOLVE_LUT_V2_COMPACT), 64);
    assert!(verify_builtin_lut_integrity().is_ok());

    // D5 quick check: 1-bit flip must be rejected
    let mut corrupted = lut::ATG_OPEN_FLAG_LUT_V2_COMPACT;
    corrupted[1234] ^= 0x0001;
    let how = OpenHow { flags: O_RDONLY, mode: 0, resolve: 0 };
    assert_eq!(
        build_open_flags_v2_with_lut(&how, &corrupted, &lut::ATG_RESOLVE_LUT_V2_COMPACT, lut::ATG_LUT_GOLDEN_FNV1A_64),
        Err(OpenFlagsError::LutIntegrityViolation)
    );
}

#[cfg(feature = "c-parity-ffi")]
#[test]
fn test_exhaustive_4194309_states_rust_vs_c_parity() {
    assert!(ffi_c_bridge::verify_c_builtin_lut_integrity());

    let mode_reps: [u64; 4] = [0, 0o644, 0o7777, 0x10000];
    let mut total_checked: u64 = 0;
    let mut mismatches: u64 = 0;

    for open_idx in 0..(1usize << 14) {
        let flags = decode_14bit_to_flags(open_idx);
        for resolve in 0u64..64u64 {
            for &mode in &mode_reps {
                let how = OpenHow { flags, mode, resolve };
                let r_res = build_open_flags_v2(&how);
                let c_res = ffi_c_bridge::c_build_open_flags_v2(&how);
                if r_res != c_res {
                    mismatches += 1;
                }
                total_checked += 1;
            }
        }
    }

    // 5 UAPI unknown-bit / out-of-range sentinel cases -> total 4,194,309 states
    let sentinels = [
        OpenHow { flags: 1u64 << 63, mode: 0, resolve: 0 },
        OpenHow { flags: O_RDONLY, mode: 0, resolve: 1u64 << 6 },
        OpenHow { flags: O_RDONLY | O_CLOEXEC, mode: 0, resolve: 0 },
        OpenHow { flags: O_WRONLY | O_CREAT | __O_SYNC, mode: 0o600, resolve: RESOLVE_IN_ROOT },
        OpenHow { flags: O_RDWR | OPENAT2_REGULAR, mode: 0, resolve: RESOLVE_CACHED },
    ];
    for how in &sentinels {
        let r_res = build_open_flags_v2(how);
        let c_res = ffi_c_bridge::c_build_open_flags_v2(how);
        if r_res != c_res {
            mismatches += 1;
        }
        total_checked += 1;
    }

    assert_eq!(total_checked, 4_194_309);
    assert_eq!(mismatches, 0);
}

#[test]
fn ce01_to_ce04_acc_mode_3_regression() {
    // CE-01 (CRITICAL FAIL-OPEN fixed): O_DIRECTORY | 3 must match O_DIRECTORY | O_RDWR (-EINVAL)
    let ce01 = OpenHow { flags: 0x10003, mode: 0, resolve: 0 };
    let ref01 = OpenHow { flags: 0x10002, mode: 0, resolve: 0 };
    assert!(build_open_flags_v2(&ce01).is_err());
    assert_eq!(build_open_flags_v2(&ce01), build_open_flags_v2(&ref01));
    // CE-02: __O_TMPFILE | O_DIRECTORY | 3 -> Ok with acc_mode = 6 (MAY_READ|MAY_WRITE)
    let ce02 = OpenHow { flags: 0x410003, mode: 0, resolve: 0 };
    let r2 = build_open_flags_v2(&ce02).expect("CE-02 must succeed under Linux 7.4.0 ACC_MODE(3)=6");
    assert_eq!(r2.acc_mode, 6);
    // CE-03: O_DIRECTORY | O_CREAT | O_EXCL | 3 + RESOLVE_CACHED -> matches O_RDWR (-EINVAL, precedes -EAGAIN)
    let ce03 = OpenHow { flags: 0x100c3, mode: 0, resolve: 0x20 };
    let ref03 = OpenHow { flags: 0x100c2, mode: 0, resolve: 0x20 };
    assert!(build_open_flags_v2(&ce03).is_err());
    assert_eq!(build_open_flags_v2(&ce03), build_open_flags_v2(&ref03));
    // CE-04: flags = 3 -> Ok with acc_mode = 6
    let ce04 = OpenHow { flags: 0x3, mode: 0, resolve: 0 };
    let r4 = build_open_flags_v2(&ce04).expect("CE-04 must succeed");
    assert_eq!(r4.acc_mode, 6);
}
