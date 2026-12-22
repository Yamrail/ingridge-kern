// SPDX-License-Identifier: GPL-2.0-only
// SPDX-License-Identifier: MIT
/*
 * Ingridge Kern R002.5 — KUnit Immutable RCU Policy Lifecycle Test.
 * Verifies rcu_assign_pointer / rcu_dereference / call_rcu / rcu_barrier with KASAN.
 */
#include <kunit/test.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>

#include "../c_core/atg_open_policy_rcu.h"

static struct atg_open_policy __rcu *kunit_active_policy;

static void atg_policy_rcu_free_cb(struct rcu_head *rh)
{
	struct atg_open_policy *p = container_of(rh, struct atg_open_policy, rcu);
	kfree(p);
}

static void atg_test_rcu_immutable_epoch_swap(struct kunit *test)
{
	struct atg_open_policy *p1, *p2, *cur;
	u64 seen_epoch;

	p1 = kzalloc(sizeof(*p1), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, p1);
	p1->policy_epoch = 1;
	p1->deny_open_mask = IK_O_CREAT;
	p1->epoch_checksum = p1->policy_epoch ^ p1->deny_open_mask ^ p1->deny_resolve_mask ^ ATG_POLICY_CHECKSUM_SALT;
	rcu_assign_pointer(kunit_active_policy, p1);

	p2 = kzalloc(sizeof(*p2), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, p2);
	p2->policy_epoch = 2;
	p2->deny_open_mask = IK_O_TRUNC;
	p2->epoch_checksum = p2->policy_epoch ^ p2->deny_open_mask ^ p2->deny_resolve_mask ^ ATG_POLICY_CHECKSUM_SALT;

	rcu_read_lock();
	cur = rcu_dereference(kunit_active_policy);
	seen_epoch = cur ? cur->policy_epoch : 0;
	rcu_read_unlock();
	KUNIT_EXPECT_EQ(test, seen_epoch, 1ULL);

	rcu_assign_pointer(kunit_active_policy, p2);
	call_rcu(&p1->rcu, atg_policy_rcu_free_cb);
	rcu_barrier();

	rcu_read_lock();
	cur = rcu_dereference(kunit_active_policy);
	seen_epoch = cur ? cur->policy_epoch : 0;
	rcu_read_unlock();
	KUNIT_EXPECT_EQ(test, seen_epoch, 2ULL);

	rcu_assign_pointer(kunit_active_policy, NULL);
	call_rcu(&p2->rcu, atg_policy_rcu_free_cb);
	rcu_barrier();
}

static struct kunit_case atg_policy_rcu_test_cases[] = {
	KUNIT_CASE(atg_test_rcu_immutable_epoch_swap),
	{}
};

static struct kunit_suite atg_policy_rcu_test_suite = {
	.name = "ingridge_kern_atg_policy_rcu_r002_5",
	.test_cases = atg_policy_rcu_test_cases,
};

kunit_test_suite(atg_policy_rcu_test_suite);
MODULE_LICENSE("Dual MIT/GPL");
