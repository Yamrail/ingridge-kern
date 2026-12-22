// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ingridge Kern R003.5 — KUnit Harness for K3 (7.4.0 io_uring SQE Batch Quarantine)
 * Single-source pinned to 7.4.0 (c912c0c9): IORING_OP_LAST=65, IOSQE_VALID_MASK=0x7F.
 */
#include <kunit/test.h>
#include <linux/kernel.h>
#include <uapi/linux/io_uring.h>

#define IK_IOSQE_VALID_MASK 0x7FU
#define IK_IOSQE_LINK_BOTH  (IOSQE_IO_LINK | IOSQE_IO_HARDLINK)

static int ik_k3_sqe_batch_check(const u8 *ops, const u8 *sflags,
				 const u32 *oflags, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++) {
		if (ops[i] >= IORING_OP_LAST)
			return -EINVAL;
		if (sflags[i] & ~IK_IOSQE_VALID_MASK)
			return -EINVAL;
		if ((sflags[i] & IK_IOSQE_LINK_BOTH) == IK_IOSQE_LINK_BOTH)
			return -EINVAL;
		if (oflags[i] != 0)
			return -EINVAL;
	}
	return 0;
}

static void atg_k3_abi_7_4_0_pin_test(struct kunit *test)
{
	u8 op_ok[2] = { 0, IORING_OP_LAST - 1 };
	u8 sf_ok[2] = { IOSQE_FIXED_FILE | IOSQE_ASYNC, IOSQE_CQE_SKIP_SUCCESS };
	u32 of_ok[2] = { 0, 0 };
	u8 op_bad = IORING_OP_LAST;
	u8 sf_reserved = 0x80;
	u8 sf_both_links = IK_IOSQE_LINK_BOTH;
	u32 of_zero = 0;

	/* Compile-time / runtime ABI pin verification against pinned 7.4.0 UAPI */
	KUNIT_EXPECT_EQ(test, (int)IORING_OP_LAST, 65);
	KUNIT_EXPECT_EQ(test, ik_k3_sqe_batch_check(op_ok, sf_ok, of_ok, 2), 0);
	KUNIT_EXPECT_EQ(test, ik_k3_sqe_batch_check(&op_bad, &sf_ok[0], &of_zero, 1), -EINVAL);
	KUNIT_EXPECT_EQ(test, ik_k3_sqe_batch_check(&op_ok[0], &sf_reserved, &of_zero, 1), -EINVAL);
	KUNIT_EXPECT_EQ(test, ik_k3_sqe_batch_check(&op_ok[0], &sf_both_links, &of_zero, 1), -EINVAL);
}

static struct kunit_case atg_k3_test_cases[] = {
	KUNIT_CASE(atg_k3_abi_7_4_0_pin_test),
	{}
};

static struct kunit_suite atg_k3_test_suite = {
	.name = "ingridge_atg_k3_io_uring_sqe",
	.test_cases = atg_k3_test_cases,
};

kunit_test_suite(atg_k3_test_suite);
MODULE_LICENSE("GPL");
