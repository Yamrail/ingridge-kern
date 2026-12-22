// SPDX-License-Identifier: MIT
use atg_bitseq_pipe::{k1_validate, k2_bitmap_quarantine, k3_batch_sqe_quarantine, Utf8Mode};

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
fn test_k1_k2_k3_safe_rust_basic() {
    assert!(k1_validate(b"/usr/bin/ingridge", Utf8Mode::StrictRfc3629).is_ok());
    assert!(k1_validate(b"abc\x00def", Utf8Mode::AiPathQuarantine).is_err());
    assert!(k1_validate(&[0xE3, 0x81, 0x82], Utf8Mode::AiPathQuarantine).is_ok());
    assert!(k2_bitmap_quarantine(&[0x55], &[0xFF], &[0x00], 8).is_ok());
    assert!(k2_bitmap_quarantine(&[0x55], &[0xFF], &[0x01], 8).is_err());
    assert!(k3_batch_sqe_quarantine(&[64], &[0x73], &[0]).is_ok());
    assert!(k3_batch_sqe_quarantine(&[65], &[0x00], &[0]).is_err());
    assert!(k3_batch_sqe_quarantine(&[0], &[0x80], &[0]).is_err());
}

#[cfg(feature = "c-parity-ffi")]
#[test]
fn test_rust_vs_c_parity_100k() {
    use atg_bitseq_pipe::ffi_c_bridge as c;
    assert_eq!(c::c_verify_tables(), 0);
    assert_eq!(c::c_golden_fnv1a(), atg_bitseq_pipe::GOLDEN_FNV1A_64);

    let mut rng = 0x2026_1222_CAFE_BABEu64;
    let mut buf = [0u8; 64];
    for i in 0..40_000u64 {
        let len = (xorshift64(&mut rng) % 64) as usize;
        for b in buf.iter_mut().take(len) {
            let v = (xorshift64(&mut rng) & 0xFF) as u8;
            *b = if (i & 3) == 0 { v & 0x7F } else { v };
        }
        let mode = if (i & 1) == 0 {
            Utf8Mode::StrictRfc3629
        } else {
            Utf8Mode::AiPathQuarantine
        };
        let r_rs = k1_validate(&buf[..len], mode).map_or_else(|e| e.to_errno(), |_| 0);
        let r_cs = c::c_k1_scalar(&buf[..len], mode);
        let r_ca = c::c_k1_avx2(&buf[..len], mode);
        assert_eq!(r_rs, r_cs, "K1 Rust vs C scalar mismatch at {i}");
        assert_eq!(r_rs, r_ca, "K1 Rust vs C avx2 mismatch at {i}");
    }

    for _ in 0..30_000u64 {
        let n_bits = (xorshift64(&mut rng) % 257) as usize;
        let s = [xorshift64(&mut rng), xorshift64(&mut rng), xorshift64(&mut rng), xorshift64(&mut rng), xorshift64(&mut rng)];
        let a = [xorshift64(&mut rng), xorshift64(&mut rng), xorshift64(&mut rng), xorshift64(&mut rng), xorshift64(&mut rng)];
        let f = [xorshift64(&mut rng) & 0x0F, 0, 0, 0, 0];
        let r_rs = k2_bitmap_quarantine(&s, &a, &f, n_bits).map_or_else(|e| e.to_errno(), |_| 0);
        let r_cc = c::c_k2_canon(&s, &a, &f, n_bits);
        assert_eq!(r_rs, r_cc, "K2 Rust vs C canon mismatch");
    }

    for _ in 0..30_000u64 {
        let cnt = ((xorshift64(&mut rng) % 8) + 1) as usize;
        let mut ops = [0u8; 8];
        let mut sf = [0u8; 8];
        let mut of = [0u32; 8];
        for j in 0..cnt {
            let v = xorshift64(&mut rng);
            ops[j] = (v & 0xFF) as u8;
            sf[j] = ((v >> 8) & 0xFF) as u8;
            of[j] = if (v >> 16) & 7 == 0 { (v >> 24) as u32 } else { 0 };
        }
        let r_rs = k3_batch_sqe_quarantine(&ops[..cnt], &sf[..cnt], &of[..cnt])
            .map_or_else(|e| e.to_errno(), |_| 0);
        let r_cs = c::c_k3_batch(&ops[..cnt], &sf[..cnt], &of[..cnt], true);
        let r_ca = c::c_k3_batch(&ops[..cnt], &sf[..cnt], &of[..cnt], false);
        assert_eq!(r_rs, r_cs, "K3 Rust vs C scalar mismatch");
        assert_eq!(r_rs, r_ca, "K3 Rust vs C avx2 mismatch");
    }
}
