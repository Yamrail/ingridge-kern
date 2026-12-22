// SPDX-License-Identifier: MIT
// Single-source 7.4.0 (c912c0c9) io_uring ABI constants for Ingridge Kern R003.5.
#![forbid(unsafe_code)]
pub const IORING_OP_LAST: usize = 65;
pub const IOSQE_FIXED_FILE: u8 = 0x1;
pub const IOSQE_IO_DRAIN: u8 = 0x2;
pub const IOSQE_IO_LINK: u8 = 0x4;
pub const IOSQE_IO_HARDLINK: u8 = 0x8;
pub const IOSQE_ASYNC: u8 = 0x10;
pub const IOSQE_BUFFER_SELECT: u8 = 0x20;
pub const IOSQE_CQE_SKIP_SUCCESS: u8 = 0x40;
pub const IOSQE_VALID_MASK: u8 = 0x7f;
pub const IORING_SETUP_IOPOLL: u32 = 0x1;
pub const IORING_SETUP_SQPOLL: u32 = 0x2;
pub const IORING_SETUP_SQ_AFF: u32 = 0x4;
pub const IORING_SETUP_CQSIZE: u32 = 0x8;
pub const IORING_SETUP_CLAMP: u32 = 0x10;
pub const IORING_SETUP_ATTACH_WQ: u32 = 0x20;
pub const IORING_SETUP_R_DISABLED: u32 = 0x40;
pub const IORING_SETUP_SUBMIT_ALL: u32 = 0x80;
pub const IORING_SETUP_COOP_TASKRUN: u32 = 0x100;
pub const IORING_SETUP_TASKRUN_FLAG: u32 = 0x200;
pub const IORING_SETUP_SQE128: u32 = 0x400;
pub const IORING_SETUP_CQE32: u32 = 0x800;
pub const IORING_SETUP_SINGLE_ISSUER: u32 = 0x1000;
pub const IORING_SETUP_DEFER_TASKRUN: u32 = 0x2000;
pub const IORING_SETUP_NO_MMAP: u32 = 0x4000;
pub const IORING_SETUP_REGISTERED_FD_ONLY: u32 = 0x8000;
pub const IORING_SETUP_NO_SQARRAY: u32 = 0x10000;
pub const IORING_SETUP_HYBRID_IOPOLL: u32 = 0x20000;
pub const IORING_SETUP_CQE_MIXED: u32 = 0x40000;
pub const IORING_SETUP_SQE_MIXED: u32 = 0x80000;
pub const IORING_SETUP_SQ_REWIND: u32 = 0x100000;
pub const IORING_SETUP_VALID_MASK: u32 = 0x1fffff;
