/* SPDX-License-Identifier: MIT */
/* Single-source-of-truth 7.4.0 ABI constants (userspace fallback; kernel builds use native headers). */
#ifndef INGRIDGE_ABI_CONSTANTS_7_4_0_H
#define INGRIDGE_ABI_CONSTANTS_7_4_0_H

#ifdef __KERNEL__
#include <linux/fcntl.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/openat2.h>
#include <linux/stat.h>
#include <linux/errno.h>
#define IK_O_ACCMODE         O_ACCMODE
#define IK_O_RDONLY          O_RDONLY
#define IK_O_WRONLY          O_WRONLY
#define IK_O_RDWR            O_RDWR
#define IK_O_CREAT           O_CREAT
#define IK_O_EXCL            O_EXCL
#define IK_O_TRUNC           O_TRUNC
#define IK_O_APPEND          O_APPEND
#define IK_O_NONBLOCK        O_NONBLOCK
#define IK_O_DSYNC           O_DSYNC
#define IK_O_DIRECT          O_DIRECT
#define IK_O_DIRECTORY       O_DIRECTORY
#define IK_O_NOFOLLOW        O_NOFOLLOW
#define IK_O_CLOEXEC         O_CLOEXEC
#define IK___O_SYNC          __O_SYNC
#define IK_O_PATH            O_PATH
#define IK___O_TMPFILE       __O_TMPFILE
#define IK_O_EMPTYPATH       O_EMPTYPATH
#define IK___O_REGULAR       __O_REGULAR
#define IK_OPENAT2_REGULAR   OPENAT2_REGULAR
#define IK_MAY_READ          MAY_READ
#define IK_MAY_WRITE         MAY_WRITE
#define IK_MAY_APPEND        MAY_APPEND
#define IK_LOOKUP_FOLLOW     LOOKUP_FOLLOW
#define IK_LOOKUP_DIRECTORY  LOOKUP_DIRECTORY
#define IK_LOOKUP_EMPTY      LOOKUP_EMPTY
#define IK_LOOKUP_CACHED     LOOKUP_CACHED
#define IK_LOOKUP_OPEN       LOOKUP_OPEN
#define IK_LOOKUP_CREATE     LOOKUP_CREATE
#define IK_LOOKUP_EXCL       LOOKUP_EXCL
#define IK_LOOKUP_NO_SYMLINKS   LOOKUP_NO_SYMLINKS
#define IK_LOOKUP_NO_MAGICLINKS LOOKUP_NO_MAGICLINKS
#define IK_LOOKUP_NO_XDEV    LOOKUP_NO_XDEV
#define IK_LOOKUP_BENEATH    LOOKUP_BENEATH
#define IK_LOOKUP_IN_ROOT    LOOKUP_IN_ROOT
#define IK_S_IALLUGO         S_IALLUGO
#define IK_S_IRWXUGO         S_IRWXUGO
#define IK_S_ISVTX           S_ISVTX
#define IK_S_IFDIR           S_IFDIR
#define IK_S_IFREG           S_IFREG
#define IK_EINVAL_NEG        (-EINVAL)
#define IK_EAGAIN_NEG        (-EAGAIN)
#define IK_ENOMEM_NEG        (-ENOMEM)
#else
#include <stdint.h>
#define IK_O_ACCMODE              (0x3u)
#define IK_O_RDONLY               (0x0u)
#define IK_O_WRONLY               (0x1u)
#define IK_O_RDWR                 (0x2u)
#define IK_O_CREAT                (0x40u)
#define IK_O_EXCL                 (0x80u)
#define IK_O_TRUNC                (0x200u)
#define IK_O_APPEND               (0x400u)
#define IK_O_NONBLOCK             (0x800u)
#define IK_O_DSYNC                (0x1000u)
#define IK_O_DIRECT               (0x4000u)
#define IK_O_DIRECTORY            (0x10000u)
#define IK_O_NOFOLLOW             (0x20000u)
#define IK_O_CLOEXEC              (0x80000u)
#define IK___O_SYNC               (0x100000u)
#define IK_O_PATH                 (0x200000u)
#define IK___O_TMPFILE            (0x400000u)
#define IK_O_EMPTYPATH            (0x800000u)
#define IK___O_REGULAR            (0x1000000u)
#define IK_OPENAT2_REGULAR        (0x100000000ULL)
#define IK_RESOLVE_NO_XDEV        (0x1u)
#define IK_RESOLVE_NO_MAGICLINKS  (0x2u)
#define IK_RESOLVE_NO_SYMLINKS    (0x4u)
#define IK_RESOLVE_BENEATH        (0x8u)
#define IK_RESOLVE_IN_ROOT        (0x10u)
#define IK_RESOLVE_CACHED         (0x20u)
#define IK_MAY_WRITE              (0x2u)
#define IK_MAY_READ               (0x4u)
#define IK_MAY_APPEND             (0x8u)
#define IK_LOOKUP_FOLLOW          (0x1u)
#define IK_LOOKUP_DIRECTORY       (0x2u)
#define IK_LOOKUP_EMPTY           (0x8u)
#define IK_LOOKUP_CACHED          (0x200u)
#define IK_LOOKUP_OPEN            (0x10000u)
#define IK_LOOKUP_CREATE          (0x20000u)
#define IK_LOOKUP_EXCL            (0x40000u)
#define IK_LOOKUP_NO_SYMLINKS     (0x1000000u)
#define IK_LOOKUP_NO_MAGICLINKS   (0x2000000u)
#define IK_LOOKUP_NO_XDEV         (0x4000000u)
#define IK_LOOKUP_BENEATH         (0x8000000u)
#define IK_LOOKUP_IN_ROOT         (0x10000000u)
#define IK_S_IALLUGO              (0xfffu)
#define IK_S_IRWXUGO              (0x1ffu)
#define IK_S_ISVTX                (0x200u)
#define IK_S_IFDIR                (0x4000u)
#define IK_S_IFREG                (0x8000u)
#define IK_EINVAL_NEG             (-22)
#define IK_EAGAIN_NEG             (-11)
#define IK_ENOMEM_NEG             (-12)
#endif
#endif /* INGRIDGE_ABI_CONSTANTS_7_4_0_H */
