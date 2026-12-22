// SPDX-License-Identifier: MIT
//! Ingridge Kern R003.5 — Safe Rust Bit-Sequence & Spatial Stencil Pipe (Zero Dependencies).
//! Public API is strictly `#![forbid(unsafe_code)]`; FFI parity bridge is isolated under `c-parity-ffi`.
#![cfg_attr(not(feature = "c-parity-ffi"), forbid(unsafe_code))]

#[path = "../../../abi/abi_constants_7_4_0_r003.rs"]
pub mod abi;

#[cfg(feature = "c-parity-ffi")]
pub mod ffi_c_bridge;

pub const DEFAULT_PARALLEL_THRESHOLD_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_LEN: usize = 512 * 1024 * 1024;
pub const GOLDEN_FNV1A_64: u64 = 0xedf2_884c_8e66_4503;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Utf8Mode {
    StrictRfc3629 = 0,
    AiPathQuarantine = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeError {
    InvalidInput,
    OutOfMemory,
    AccessDenied,
    IllegalByteSequence,
}

impl PipeError {
    pub const fn to_errno(self) -> i32 {
        match self {
            PipeError::InvalidInput => -22,
            PipeError::OutOfMemory => -12,
            PipeError::AccessDenied => -13,
            PipeError::IllegalByteSequence => -84,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ExecOptions {
    pub mode: Utf8Mode,
    pub parallel_threshold_bytes: usize,
    pub fallback_single_thread_on_oom: bool,
}

impl Default for ExecOptions {
    fn default() -> Self {
        Self {
            mode: Utf8Mode::StrictRfc3629,
            parallel_threshold_bytes: DEFAULT_PARALLEL_THRESHOLD_BYTES,
            fallback_single_thread_on_oom: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqeOpRule {
    pub allowed_op_flags: u32,
    pub allowed_sqe_flags: u8,
    pub valid_opcode: u8,
    pub flags_meta: u16,
}

pub const K1_BYTE1_HI: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x04, 0x08,
];
pub const K1_BYTE1_LO: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
pub const K1_BYTE2_HI: [u8; 16] = [
    0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
    0x20, 0x40, 0x80, 0x80, 0x10, 0x10, 0x10, 0x10,
];

/// K1: Branchless-style RFC 3629 UTF-8 + optional AI path quarantine (rejects NUL and C0 controls).
pub fn k1_validate(buf: &[u8], mode: Utf8Mode) -> Result<(), PipeError> {
    if buf.len() > MAX_LEN {
        return Err(PipeError::InvalidInput);
    }
    let mut i = 0usize;
    let n = buf.len();
    while i < n {
        let b0 = buf[i];
        if b0 < 0x80 {
            if mode == Utf8Mode::AiPathQuarantine && (b0 == 0x00 || b0 < 0x20 || b0 == 0x7F) {
                return Err(PipeError::IllegalByteSequence);
            }
            i += 1;
        } else if (0xC2..=0xDF).contains(&b0) {
            if i + 1 >= n || (buf[i + 1] & 0xC0) != 0x80 {
                return Err(PipeError::IllegalByteSequence);
            }
            i += 2;
        } else if b0 == 0xE0 {
            if i + 2 >= n || !(0xA0..=0xBF).contains(&buf[i + 1]) || (buf[i + 2] & 0xC0) != 0x80 {
                return Err(PipeError::IllegalByteSequence);
            }
            i += 3;
        } else if (0xE1..=0xEC).contains(&b0) || (0xEE..=0xEF).contains(&b0) {
            if i + 2 >= n || (buf[i + 1] & 0xC0) != 0x80 || (buf[i + 2] & 0xC0) != 0x80 {
                return Err(PipeError::IllegalByteSequence);
            }
            i += 3;
        } else if b0 == 0xED {
            if i + 2 >= n || !(0x80..=0x9F).contains(&buf[i + 1]) || (buf[i + 2] & 0xC0) != 0x80 {
                return Err(PipeError::IllegalByteSequence);
            }
            i += 3;
        } else if b0 == 0xF0 {
            if i + 3 >= n
                || !(0x90..=0xBF).contains(&buf[i + 1])
                || (buf[i + 2] & 0xC0) != 0x80
                || (buf[i + 3] & 0xC0) != 0x80
            {
                return Err(PipeError::IllegalByteSequence);
            }
            i += 4;
        } else if (0xF1..=0xF3).contains(&b0) {
            if i + 3 >= n
                || (buf[i + 1] & 0xC0) != 0x80
                || (buf[i + 2] & 0xC0) != 0x80
                || (buf[i + 3] & 0xC0) != 0x80
            {
                return Err(PipeError::IllegalByteSequence);
            }
            i += 4;
        } else if b0 == 0xF4 {
            if i + 3 >= n
                || !(0x80..=0x8F).contains(&buf[i + 1])
                || (buf[i + 2] & 0xC0) != 0x80
                || (buf[i + 3] & 0xC0) != 0x80
            {
                return Err(PipeError::IllegalByteSequence);
            }
            i += 4;
        } else {
            return Err(PipeError::IllegalByteSequence);
        }
    }
    Ok(())
}

/// K2: Canonical bitmap quarantine (all set subject bits must be allowed and none forbidden).
pub fn k2_bitmap_quarantine(
    subject: &[u64],
    allowed_mask: &[u64],
    forbidden_mask: &[u64],
    n_bits: usize,
) -> Result<(), PipeError> {
    let n_words = n_bits.div_ceil(64);
    if subject.len() < n_words || allowed_mask.len() < n_words || forbidden_mask.len() < n_words {
        return Err(PipeError::InvalidInput);
    }
    if n_bits == 0 {
        return Ok(());
    }
    let full_words = n_bits / 64;
    let rem_bits = n_bits % 64;
    let mut bad = 0u64;
    for i in 0..full_words {
        let s = subject[i];
        bad |= (s & !allowed_mask[i]) | (s & forbidden_mask[i]);
    }
    if rem_bits > 0 {
        let tail_mask = (1u64 << rem_bits) - 1;
        let s = subject[full_words] & tail_mask;
        bad |= (s & !allowed_mask[full_words]) | (s & forbidden_mask[full_words]);
    }
    if bad == 0 {
        Ok(())
    } else {
        Err(PipeError::AccessDenied)
    }
}

/// K3: Linux 7.4.0 (c912c0c9) io_uring SQE batch quarantine (IORING_OP_LAST=65, IOSQE_VALID_MASK=0x7F).
pub fn k3_batch_sqe_quarantine(
    opcodes: &[u8],
    sqe_flags: &[u8],
    op_flags: &[u32],
) -> Result<(), PipeError> {
    if opcodes.len() != sqe_flags.len() || opcodes.len() != op_flags.len() {
        return Err(PipeError::InvalidInput);
    }
    let link_both = abi::IOSQE_IO_LINK | abi::IOSQE_IO_HARDLINK;
    for i in 0..opcodes.len() {
        let op = opcodes[i] as usize;
        let sf = sqe_flags[i];
        let of = op_flags[i];
        if op >= abi::IORING_OP_LAST {
            return Err(PipeError::InvalidInput);
        }
        if (sf & !abi::IOSQE_VALID_MASK) != 0 {
            return Err(PipeError::InvalidInput);
        }
        if (sf & link_both) == link_both {
            return Err(PipeError::InvalidInput);
        }
        if of != 0 {
            return Err(PipeError::InvalidInput);
        }
    }
    Ok(())
}
