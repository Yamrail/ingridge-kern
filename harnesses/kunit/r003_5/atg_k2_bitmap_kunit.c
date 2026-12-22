// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ingridge Kern R003.5 — KUnit Harness for K2 (Canonical Auto-Vec Bitmap Quarantine)
 */
#include <kunit/test.h>
#include <linux/kernel.h>
#include <linux/types.h>

static int ik_k2_bitmap_quarantine(const u64 *subject, const u64 *allowed,
				   const u64 *forbidden, size_t n_bits)
{
	size_t full_words = n_bits >> 6;
	size_t rem_bits = n_bits & 63U;
	u64 bad = 0;
	size_t i;

	if (n_bits == 0)
		return 0;
	if (!subject || !allowed || !forbidden)
		return -EINVAL;
	for (i = 0; i < full_words; i++) {
		u64 s = subject[i];

		bad |= (s & ~allowed[i]) | (s & forbidden[i]);
	}
	if (rem_bits) {
		u64 mask = (1ULL << rem_bits) - 1ULL;
		u64 s = subject[full_words] & mask;

		bad |= (s & ~allowed[full_words]) | (s & forbidden[full_words]);
	}
	return bad ? -EACCES : 0;
}

static void atg_k2_boundary_bits_test(struct kunit *test)
{
	u64 subj[2] = { 0x5555555555555555ULL, 0x000000000000000FULL };
	u64 allw[2] = { ~0ULL, 0x0000000000000007ULL };
	u64 forb[2] = { 0ULL, 0ULL };

	/* First 67 bits pass; 68th bit (bit 3 of word 1) is disallowed -> -EACCES */
	KUNIT_EXPECT_EQ(test, ik_k2_bitmap_quarantine(subj, allw, forb, 67), 0);
	KUNIT_EXPECT_EQ(test, ik_k2_bitmap_quarantine(subj, allw, forb, 68), -EACCES);

	/* Forbidden overrides allowed */
	forb[0] = 0x1ULL;
	KUNIT_EXPECT_EQ(test, ik_k2_bitmap_quarantine(subj, allw, forb, 64), -EACCES);
}

static struct kunit_case atg_k2_test_cases[] = {
	KUNIT_CASE(atg_k2_boundary_bits_test),
	{}
};

static struct kunit_suite atg_k2_test_suite = {
	.name = "ingridge_atg_k2_bitmap",
	.test_cases = atg_k2_test_cases,
};

kunit_test_suite(atg_k2_test_suite);
MODULE_LICENSE("GPL");
