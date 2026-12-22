// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ingridge Kern R004 — KUnit Harness for S4 (Landlock / Commoncap / Net Socket)
 * Pinned to 7.4.0 (c912c0c9) UAPI: CAP_LAST_CAP=40, LANDLOCK_ACCESS_FS=17b,
 * LANDLOCK_ACCESS_NET=4b, AF_MAX=46, SOL_SOCKET=1.
 * Note: GPL-2.0-only isolated harness; MIT clean-room core resides in c_core_r004/.
 */
#include <kunit/test.h>
#include <linux/kernel.h>
#include <linux/socket.h>
#include <uapi/linux/capability.h>
#include <uapi/linux/landlock.h>
#include <uapi/linux/prctl.h>

#define IK_CAP_VALID_MASK_64      ((1ULL << (CAP_LAST_CAP + 1)) - 1ULL)
#define IK_LANDLOCK_ACCESS_NET_ALL 0xFU
#define IK_LANDLOCK_ACCESS_FS_ALL  0x1FFFFU

static int ik_s4_k4_check(u8 req_net, u16 af, u8 allow_net, u8 forbid_net, u64 allow_af)
{
	if ((req_net & ~IK_LANDLOCK_ACCESS_NET_ALL) || af >= AF_MAX)
		return -EINVAL;
	if (!((allow_af >> af) & 1ULL))
		return -EACCES;
	if ((req_net & ~allow_net) || (req_net & forbid_net))
		return -EACCES;
	return 0;
}

static int ik_s4_k7_check(u32 req_fs, u32 allow_fs, u32 forbid_fs)
{
	if (req_fs & ~IK_LANDLOCK_ACCESS_FS_ALL)
		return -EINVAL;
	if ((req_fs & ~allow_fs) || (req_fs & forbid_fs))
		return -EACCES;
	return 0;
}

static void atg_s4_abi_7_4_0_pin_test(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, (int)CAP_LAST_CAP, 40);
	KUNIT_EXPECT_EQ(test, (int)AF_MAX, 46);
	KUNIT_EXPECT_EQ(test, (int)SOL_SOCKET, 1);
	KUNIT_EXPECT_EQ(test, (u64)IK_CAP_VALID_MASK_64, 0x1ffffffffffULL);
}

static void atg_s4_k4_k7_fail_closed_test(struct kunit *test)
{
	u64 af_allow = (1ULL << AF_UNIX) | (1ULL << AF_INET) | (1ULL << AF_INET6);

	KUNIT_EXPECT_EQ(test, ik_s4_k4_check(0x3, AF_INET, 0x3, 0x4, af_allow), 0);
	KUNIT_EXPECT_EQ(test, ik_s4_k4_check(0x4, AF_INET, 0x7, 0x4, af_allow), -EACCES);
	KUNIT_EXPECT_EQ(test, ik_s4_k4_check(0x10, AF_INET, 0xF, 0x0, af_allow), -EINVAL);
	KUNIT_EXPECT_EQ(test, ik_s4_k4_check(0x1, AF_MAX, 0xF, 0x0, af_allow), -EINVAL);

	KUNIT_EXPECT_EQ(test, ik_s4_k7_check(0x0FFF, 0x0FFF, 0x3000), 0);
	KUNIT_EXPECT_EQ(test, ik_s4_k7_check(0x1000, 0x1FFF, 0x1000), -EACCES);
	KUNIT_EXPECT_EQ(test, ik_s4_k7_check(0x20000, 0x1FFFF, 0x0), -EINVAL);
}

static struct kunit_case atg_s4_test_cases[] = {
	KUNIT_CASE(atg_s4_abi_7_4_0_pin_test),
	KUNIT_CASE(atg_s4_k4_k7_fail_closed_test),
	{}
};

static struct kunit_suite atg_s4_test_suite = {
	.name = "ingridge_atg_s4_cred_lsm",
	.test_cases = atg_s4_test_cases,
};

kunit_test_suite(atg_s4_test_suite);
MODULE_LICENSE("GPL");
