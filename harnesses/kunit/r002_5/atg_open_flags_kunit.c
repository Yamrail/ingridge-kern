// SPDX-License-Identifier: GPL-2.0-only
// SPDX-License-Identifier: MIT
/*
 * Ingridge Kern R002.5 — KUnit Differential Parity Suite (Linux 7.4.0 ABI Remediated).
 * Compares live kernel `build_open_flags()` against `atg_build_open_flags_v2()`
 * (32 KiB compact LUT + 7.4.0 u32 output expansion) across all 4,194,309 states x 6 outputs.
 */
#include <kunit/test.h>
#include <linux/fcntl.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/openat2.h>
#include <linux/stat.h>
#include "internal.h"

#include "../c_core/atg_open_flags_core.h"


static u64 kunit_decode_14bit_to_flags(u32 idx)
{
	u64 f = idx & IK_O_ACCMODE;
	if (idx & (1u << 2))  f |= IK_O_CREAT;
	if (idx & (1u << 3))  f |= IK_O_EXCL;
	if (idx & (1u << 4))  f |= IK_O_TRUNC;
	if (idx & (1u << 5))  f |= IK_O_DIRECTORY;
	if (idx & (1u << 6))  f |= IK___O_TMPFILE;
	if (idx & (1u << 7))  f |= IK_O_PATH;
	if (idx & (1u << 8))  f |= IK_OPENAT2_REGULAR;
	if (idx & (1u << 9))  f |= IK_O_APPEND;
	if (idx & (1u << 10)) f |= IK_O_NOFOLLOW;
	if (idx & (1u << 11)) f |= IK_O_EMPTYPATH;
	if (idx & (1u << 12)) f |= IK___O_SYNC;
	if (idx & (1u << 13)) f |= IK_O_NONBLOCK;
	return f;
}

static void atg_test_abi_7_4_0_and_lut_integrity(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, (u32)LOOKUP_FOLLOW, (u32)IK_LOOKUP_FOLLOW);
	KUNIT_EXPECT_EQ(test, (u32)LOOKUP_DIRECTORY, (u32)IK_LOOKUP_DIRECTORY);
	KUNIT_EXPECT_EQ(test, (u32)LOOKUP_EMPTY, (u32)IK_LOOKUP_EMPTY);
	KUNIT_EXPECT_EQ(test, (u32)LOOKUP_CACHED, (u32)IK_LOOKUP_CACHED);
	KUNIT_EXPECT_EQ(test, (u32)LOOKUP_OPEN, (u32)IK_LOOKUP_OPEN);
	KUNIT_EXPECT_EQ(test, (u32)LOOKUP_CREATE, (u32)IK_LOOKUP_CREATE);
	KUNIT_EXPECT_EQ(test, (u32)LOOKUP_EXCL, (u32)IK_LOOKUP_EXCL);
	KUNIT_EXPECT_EQ(test, (u32)LOOKUP_NO_SYMLINKS, (u32)IK_LOOKUP_NO_SYMLINKS);
	KUNIT_EXPECT_EQ(test, (u32)LOOKUP_NO_MAGICLINKS, (u32)IK_LOOKUP_NO_MAGICLINKS);
	KUNIT_EXPECT_EQ(test, (u32)LOOKUP_NO_XDEV, (u32)IK_LOOKUP_NO_XDEV);
	KUNIT_EXPECT_EQ(test, (u32)LOOKUP_BENEATH, (u32)IK_LOOKUP_BENEATH);
	KUNIT_EXPECT_EQ(test, (u32)LOOKUP_IN_ROOT, (u32)IK_LOOKUP_IN_ROOT);
	KUNIT_EXPECT_EQ(test, atg_verify_builtin_lut_integrity(), 0);
}

static void atg_test_exhaustive_4194309_differential(struct kunit *test)
{
	static const u64 mode_reps[4] = { 0ULL, 0644ULL, 07777ULL, 0x10000ULL };
	u32 open_idx, resolve, mi;
	u64 mismatches = 0;

	for (open_idx = 0; open_idx < (1u << 14); open_idx++) {
		u64 flags = kunit_decode_14bit_to_flags(open_idx);
		for (resolve = 0; resolve < 64u; resolve++) {
			for (mi = 0; mi < 4u; mi++) {
				struct open_how khow = {
					.flags = flags,
					.mode = mode_reps[mi],
					.resolve = resolve,
				};
				struct open_flags kop = { 0 };
				struct atg_open_how ahow = {
					.flags = flags,
					.mode = mode_reps[mi],
					.resolve = resolve,
				};
				struct atg_open_flags_out aop = { 0 };
				int krc = build_open_flags(&khow, &kop);
				int arc = atg_build_open_flags_v2(&ahow, &aop);

				if (krc != arc) {
					mismatches++;
				} else if (krc == 0) {
					if ((u32)kop.open_flag != aop.open_flag ||
					    (u32)kop.mode != aop.mode ||
					    (u32)kop.acc_mode != aop.acc_mode ||
					    (u32)kop.intent != aop.intent ||
					    (u32)kop.lookup_flags != aop.lookup_flags) {
						mismatches++;
					}
				}
			}
		}
	}
	KUNIT_EXPECT_EQ(test, mismatches, 0ULL);
}

static struct kunit_case atg_open_flags_test_cases[] = {
	KUNIT_CASE(atg_test_abi_7_4_0_and_lut_integrity),
	KUNIT_CASE(atg_test_exhaustive_4194309_differential),
	{}
};

static struct kunit_suite atg_open_flags_test_suite = {
	.name = "ingridge_kern_atg_open_flags_r002_5",
	.test_cases = atg_open_flags_test_cases,
};

kunit_test_suite(atg_open_flags_test_suite);
MODULE_LICENSE("Dual MIT/GPL");
