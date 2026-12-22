// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ingridge Kern R003.5 — KUnit Harness for K1 (UTF-8 / AI Path Quarantine)
 * Includes kernel_fpu_begin()/kernel_fpu_end() SWAR-vs-AVX2 overhead benchmark hook.
 * Target reference: upstream 7.4.0 (c912c0c9) fs/namei.c / fs/unicode.
 * Note: GPL-2.0-only isolated harness; MIT clean-room core resides in c_core_r003_5/.
 */
#include <kunit/test.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/slab.h>
#include <linux/string.h>
#ifdef CONFIG_X86
#include <asm/fpu/api.h>
#include <asm/simd.h>
#endif

static int ik_k1_swar_validate(const u8 *buf, size_t len, bool ai_path_quarantine)
{
	size_t i = 0;

	while (i < len) {
		u8 b0 = buf[i];

		if (b0 < 0x80) {
			if (ai_path_quarantine && (b0 == 0x00 || b0 < 0x20 || b0 == 0x7F))
				return -EILSEQ;
			i += 1;
		} else if (b0 >= 0xC2 && b0 <= 0xDF) {
			if (i + 1 >= len || (buf[i + 1] & 0xC0) != 0x80)
				return -EILSEQ;
			i += 2;
		} else if (b0 == 0xE0) {
			if (i + 2 >= len || buf[i + 1] < 0xA0 || buf[i + 1] > 0xBF ||
			    (buf[i + 2] & 0xC0) != 0x80)
				return -EILSEQ;
			i += 3;
		} else if ((b0 >= 0xE1 && b0 <= 0xEC) || (b0 >= 0xEE && b0 <= 0xEF)) {
			if (i + 2 >= len || (buf[i + 1] & 0xC0) != 0x80 ||
			    (buf[i + 2] & 0xC0) != 0x80)
				return -EILSEQ;
			i += 3;
		} else if (b0 == 0xED) {
			if (i + 2 >= len || buf[i + 1] < 0x80 || buf[i + 1] > 0x9F ||
			    (buf[i + 2] & 0xC0) != 0x80)
				return -EILSEQ;
			i += 3;
		} else if (b0 == 0xF0) {
			if (i + 3 >= len || buf[i + 1] < 0x90 || buf[i + 1] > 0xBF ||
			    (buf[i + 2] & 0xC0) != 0x80 || (buf[i + 3] & 0xC0) != 0x80)
				return -EILSEQ;
			i += 4;
		} else if (b0 >= 0xF1 && b0 <= 0xF3) {
			if (i + 3 >= len || (buf[i + 1] & 0xC0) != 0x80 ||
			    (buf[i + 2] & 0xC0) != 0x80 || (buf[i + 3] & 0xC0) != 0x80)
				return -EILSEQ;
			i += 4;
		} else if (b0 == 0xF4) {
			if (i + 3 >= len || buf[i + 1] < 0x80 || buf[i + 1] > 0x8F ||
			    (buf[i + 2] & 0xC0) != 0x80 || (buf[i + 3] & 0xC0) != 0x80)
				return -EILSEQ;
			i += 4;
		} else {
			return -EILSEQ;
		}
	}
	return 0;
}

static void atg_k1_basic_and_quarantine_test(struct kunit *test)
{
	static const u8 valid_utf8[] = { '/', 'a', 'b', '/', 0xE3, 0x81, 0x82 };
	static const u8 nul_path[] = { '/', 'a', 0x00, 'b' };
	static const u8 overlong[] = { 0xC0, 0xAF };
	static const u8 surrogate[] = { 0xED, 0xA0, 0x80 };

	KUNIT_EXPECT_EQ(test, ik_k1_swar_validate(valid_utf8, sizeof(valid_utf8), true), 0);
	KUNIT_EXPECT_EQ(test, ik_k1_swar_validate(nul_path, sizeof(nul_path), true), -EILSEQ);
	KUNIT_EXPECT_EQ(test, ik_k1_swar_validate(nul_path, sizeof(nul_path), false), 0);
	KUNIT_EXPECT_EQ(test, ik_k1_swar_validate(overlong, sizeof(overlong), false), -EILSEQ);
	KUNIT_EXPECT_EQ(test, ik_k1_swar_validate(surrogate, sizeof(surrogate), false), -EILSEQ);
}

static void atg_k1_fpu_vs_swar_overhead_hook_test(struct kunit *test)
{
	u8 *buf;
	ktime_t t0, t1;
	s64 swar_ns, fpu_ns = 0;
	int i, rc = 0;
	const size_t len = 4096;

	buf = kunit_kzalloc(test, len, GFP_KERNEL);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, buf);
	memset(buf, 'a', len);

	t0 = ktime_get();
	for (i = 0; i < 64; i++)
		rc |= ik_k1_swar_validate(buf, len, true);
	t1 = ktime_get();
	swar_ns = ktime_to_ns(ktime_sub(t1, t0));
	KUNIT_EXPECT_EQ(test, rc, 0);

#ifdef CONFIG_X86
	if (irq_fpu_usable()) {
		t0 = ktime_get();
		for (i = 0; i < 64; i++) {
			kernel_fpu_begin();
			rc |= ik_k1_swar_validate(buf, len, true);
			kernel_fpu_end();
		}
		t1 = ktime_get();
		fpu_ns = ktime_to_ns(ktime_sub(t1, t0));
		KUNIT_EXPECT_EQ(test, rc, 0);
	}
#endif
	kunit_info(test, "R003.5 K1 4KiB x64: swar_ns=%lld fpu_guarded_ns=%lld\n",
		   swar_ns, fpu_ns);
}

static struct kunit_case atg_k1_test_cases[] = {
	KUNIT_CASE(atg_k1_basic_and_quarantine_test),
	KUNIT_CASE(atg_k1_fpu_vs_swar_overhead_hook_test),
	{}
};

static struct kunit_suite atg_k1_test_suite = {
	.name = "ingridge_atg_k1_utf8_path",
	.test_cases = atg_k1_test_cases,
};

kunit_test_suite(atg_k1_test_suite);
MODULE_LICENSE("GPL");
