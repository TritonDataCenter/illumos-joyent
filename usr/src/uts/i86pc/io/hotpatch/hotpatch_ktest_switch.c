/*
 * This file and its contents are supplied under the terms of the
 * Common Development and Distribution License ("CDDL"), version 1.0.
 * You may only use this file in accordance with the terms of version
 * 1.0 of the CDDL.
 *
 * A full copy of the text of the CDDL should have accompanied this
 * source.  A copy of the CDDL is also available via the Internet at
 * http://www.illumos.org/license/CDDL.
 */

/*
 * Copyright 2026 Edgecast Cloud LLC.
 */

/*
 * hotpatch ktests: switching functions to and from their replacements, with
 * threads idle, in the code, or calling it throughout.
 */

#include <sys/types.h>
#include <sys/errno.h>
#include <sys/modctl.h>
#include <sys/thread.h>
#include <sys/proc.h>
#include <sys/disp.h>
#include <sys/sunddi.h>
#include <sys/sysmacros.h>
#include <sys/cpuvar.h>
#include <sys/processor.h>
#include <sys/ktest.h>
#include <sys/hotpatch.h>

#include "hotpatch_impl.h"
#include "hotpatch_ktest.h"

/*
 * Registering a patch redirects its target and holds the patch module;
 * disabling restores the target, and the patch can be enabled again.
 */
void
hpk_redirect_test(ktest_ctx_hdl_t *ctx)
{
	struct modctl *ctl = mod_getctl(&hpk_modlinkage);
	int nenabled = ctl->mod_nenabled;
	hotpatch_hdl_t hdl;

	KT_ASSERT3S(hptgt_value(), ==, 1, ctx);
	KT_ASSERT0(hotpatch_register(&hpk_value_desc, &hdl), ctx);
	KT_ASSERT3SG(hptgt_value(), ==, 2, ctx, out);
	KT_ASSERT3SG(hotpatch_unregister(hdl), ==, EBUSY, ctx, out);
	/* An enabled patch keeps its module from being unloaded. */
	KT_ASSERT3SG(ctl->mod_nenabled, ==, nenabled + 1, ctx, out);

	KT_ASSERT0G(hotpatch_disable(hdl), ctx, out);
	KT_ASSERT3SG(ctl->mod_nenabled, ==, nenabled, ctx, out);
	KT_ASSERT3SG(hptgt_value(), ==, 1, ctx, out);
	KT_ASSERT0G(hotpatch_enable(hdl), ctx, out);
	KT_ASSERT3SG(hptgt_value(), ==, 2, ctx, out);
	KT_ASSERT0G(hotpatch_disable(hdl), ctx, out);
	KT_ASSERT0(hotpatch_unregister(hdl), ctx);
	KT_ASSERT3S(hptgt_value(), ==, 1, ctx);
	KT_PASS(ctx);
	return;
out:
	(void) hpk_release(hdl);
}

/*
 * A static function can be replaced, and hpd_syms gives the patch the
 * address of one it can't link against.
 */
void
hpk_static_test(ktest_ctx_hdl_t *ctx)
{
	static const hotpatch_func_t funcs[] = {
		{ HPK_TGT, "hptgt_static_value", 0,
		    (hotpatch_funcptr_t)hpk_static_value }
	};
	int (*orig)(void) = NULL;
	const hotpatch_sym_t syms[] = {
		{ HPK_TGT, "hptgt_static_value", 0, (void **)&orig }
	};
	hotpatch_desc_t desc = {
		.hpd_version = HOTPATCH_VERSION,
		.hpd_name = "hpk_static",
		.hpd_modlinkage = &hpk_modlinkage,
		.hpd_funcs = funcs,
		.hpd_nfuncs = 1,
		.hpd_syms = syms,
		.hpd_nsyms = 1
	};
	hotpatch_hdl_t hdl;

	KT_ASSERT3S(hptgt_call_static(), ==, 3, ctx);
	KT_ASSERT0(hotpatch_register(&desc, &hdl), ctx);
	KT_ASSERT3SG(hptgt_call_static(), ==, 4, ctx, out);
	KT_ASSERTG(orig != NULL, ctx, out);
	KT_ASSERT0G(hotpatch_disable(hdl), ctx, out);
	KT_ASSERT3SG(orig(), ==, 3, ctx, out);
	KT_ASSERT0(hotpatch_unregister(hdl), ctx);
	KT_ASSERT3S(hptgt_call_static(), ==, 3, ctx);
	KT_PASS(ctx);
	return;
out:
	(void) hpk_release(hdl);
}

/*
 * A thread sleeping inside the target keeps the patch from being applied
 * until it leaves.
 */
void
hpk_busy_test(ktest_ctx_hdl_t *ctx)
{
	static const hotpatch_func_t funcs[] = {
		{ HPK_TGT, "hptgt_block", 0, (hotpatch_funcptr_t)hpk_block }
	};
	hotpatch_desc_t desc = {
		.hpd_version = HOTPATCH_VERSION,
		.hpd_name = "hpk_busy",
		.hpd_modlinkage = &hpk_modlinkage,
		.hpd_funcs = funcs,
		.hpd_nfuncs = 1
	};
	uint_t retries = hotpatch_retries;
	hotpatch_hdl_t hdl;
	kthread_t *t;
	kt_did_t did;
	int err;

	t = thread_create(NULL, 0, hpk_block_thread, NULL, 0, &p0, TS_RUN,
	    minclsyspri);
	did = t->t_did;
	hptgt_wait_blocked();

	hotpatch_retries = 1;
	err = hotpatch_register(&desc, &hdl);
	hotpatch_retries = retries;

	hptgt_unblock();
	thread_join(did);

	if (err == 0) {
		(void) hpk_release(hdl);
	}
	KT_ASSERT3S(err, ==, EBUSY, ctx);

	KT_ASSERT0(hotpatch_register(&desc, &hdl), ctx);
	KT_ASSERTG(hpk_redirected(hptgt_block), ctx, out);
	KT_ASSERT3SG(hptgt_block(), ==, 2, ctx, out);
	KT_ASSERT0G(hotpatch_disable(hdl), ctx, out);
	KT_ASSERT0(hotpatch_unregister(hdl), ctx);
	KT_PASS(ctx);
	return;
out:
	(void) hpk_release(hdl);
}

static kmutex_t hpk_active_lock;
static kcondvar_t hpk_active_cv;
static boolean_t hpk_active_inside;
static boolean_t hpk_active_release;

static int
hpk_block_active(void)
{
	mutex_enter(&hpk_active_lock);
	hpk_active_inside = B_TRUE;
	cv_broadcast(&hpk_active_cv);
	while (!hpk_active_release)
		cv_wait(&hpk_active_cv, &hpk_active_lock);
	hpk_active_inside = B_FALSE;
	mutex_exit(&hpk_active_lock);
	return (2);
}

static boolean_t
hpk_active_wait(void)
{
	clock_t deadline = ddi_get_lbolt() + drv_usectohz(5 * MICROSEC);

	mutex_enter(&hpk_active_lock);
	while (!hpk_active_inside &&
	    cv_timedwait(&hpk_active_cv, &hpk_active_lock, deadline) != -1) {
		;
	}
	mutex_exit(&hpk_active_lock);
	return (hpk_active_inside);
}

/*
 * A HOTPATCH_F_ENTRY patch goes in while a thread sleeps in the old code,
 * and once disabled it drains until no thread is left in this module.
 */
void
hpk_active_test(ktest_ctx_hdl_t *ctx)
{
	static const hotpatch_func_t funcs[] = {
		{ HPK_TGT, "hptgt_block", 0,
		    (hotpatch_funcptr_t)hpk_block_active, 0, HOTPATCH_F_ENTRY,
		    "test: both copies block and return" }
	};
	hotpatch_desc_t desc = {
		.hpd_version = HOTPATCH_VERSION,
		.hpd_name = "hpk_active",
		.hpd_modlinkage = &hpk_modlinkage,
		.hpd_funcs = funcs,
		.hpd_nfuncs = 1
	};
	uint_t retries = hotpatch_retries;
	hotpatch_hdl_t hdl;
	kt_did_t old_did, new_did;
	boolean_t inside;
	int err, disable_err, unreg_err, conflict_err;
	int drain_err = -1, inject_err = -1;

	hpk_active_inside = B_FALSE;
	hpk_active_release = B_FALSE;
	old_did = thread_create(NULL, 0, hpk_block_thread, NULL, 0, &p0,
	    TS_RUN, minclsyspri)->t_did;
	hptgt_wait_blocked();

	hotpatch_retries = 1;
	err = hotpatch_register(&desc, &hdl);
	hotpatch_retries = retries;
	if (err != 0 || !hpk_redirected(hptgt_block)) {
		hptgt_unblock();
		thread_join(old_did);
		KT_ASSERT0(err, ctx);
		(void) hpk_release(hdl);
		KT_FAIL(ctx, "hptgt_block() isn't redirected");
		return;
	}

	new_did = thread_create(NULL, 0, hpk_block_thread, NULL, 0, &p0,
	    TS_RUN, minclsyspri)->t_did;
	inside = hpk_active_wait();

	disable_err = hotpatch_disable(hdl);
	/* If this succeeds the test has failed, and hdl is gone. */
	if ((unreg_err = hotpatch_unregister(hdl)) != 0) {
		hotpatch_retries = 0;
		drain_err = hotpatch_disable(hdl);
		hotpatch_retries = retries;
	}
	conflict_err = hpk_try(HPK_TGT, "hptgt_block", 0, hpk_block);

	mutex_enter(&hpk_active_lock);
	hpk_active_release = B_TRUE;
	cv_broadcast(&hpk_active_cv);
	mutex_exit(&hpk_active_lock);
	thread_join(new_did);
	hptgt_unblock();
	thread_join(old_did);

	if (unreg_err != 0) {
		/* A drain checks for high-level interrupts like any other. */
		hotpatch_inject_patch = "hpk_active";
		hotpatch_inject = HP_INJ_PIL;
		inject_err = hotpatch_disable(hdl);
		hotpatch_inject = 0;
		hotpatch_inject_patch = NULL;

		err = hpk_release(hdl);
	}

	KT_ASSERT(inside, ctx);
	KT_ASSERT0(disable_err, ctx);
	KT_ASSERT3S(unreg_err, ==, EBUSY, ctx);
	KT_ASSERT3S(inject_err, ==, EAGAIN, ctx);
	KT_ASSERT3S(drain_err, ==, EBUSY, ctx);
	KT_ASSERT3S(conflict_err, ==, EBUSY, ctx);
	KT_ASSERT0(err, ctx);
	KT_PASS(ctx);
}

/*
 * A function listed in hpd_quiesce holds off a HOTPATCH_F_ENTRY patch while
 * a thread is in it, even though the patch doesn't replace it. Its first
 * byte counts, since a thread there will run it.
 */
void
hpk_quiesce_test(ktest_ctx_hdl_t *ctx)
{
	static const hotpatch_func_t funcs[] = {
		{ HPK_TGT, "hptgt_value", 0, (hotpatch_funcptr_t)hpk_value, 0,
		    HOTPATCH_F_ENTRY, "test: both copies return a constant" }
	};
	static const hotpatch_quiesce_t quiesce[] = {
		{ HPK_TGT, "hptgt_block", 0 }
	};
	hotpatch_desc_t desc = {
		.hpd_version = HOTPATCH_VERSION,
		.hpd_name = "hpk_quiesce",
		.hpd_modlinkage = &hpk_modlinkage,
		.hpd_funcs = funcs,
		.hpd_nfuncs = 1,
		.hpd_quiesce = quiesce,
		.hpd_nquiesce = 1
	};
	uint_t retries = hotpatch_retries;
	hotpatch_hdl_t hdl;
	kt_did_t did;
	int err, first[2];

	hpk_mark_try(&desc, "hptgt_block", 0, &first[0], &first[1]);
	KT_ASSERT3S(first[0], ==, EBUSY, ctx);
	KT_ASSERT0(first[1], ctx);

	did = thread_create(NULL, 0, hpk_block_thread, NULL, 0, &p0, TS_RUN,
	    minclsyspri)->t_did;
	hptgt_wait_blocked();

	hotpatch_retries = 1;
	err = hotpatch_register(&desc, &hdl);
	hotpatch_retries = retries;

	hptgt_unblock();
	thread_join(did);

	if (err == 0) {
		(void) hpk_release(hdl);
	}
	KT_ASSERT3S(err, ==, EBUSY, ctx);

	KT_ASSERT0(hotpatch_register(&desc, &hdl), ctx);
	KT_ASSERT3SG(hptgt_value(), ==, 2, ctx, out);
	KT_ASSERT0(hpk_release(hdl), ctx);
	KT_PASS(ctx);
	return;
out:
	(void) hpk_release(hdl);
}

#define	HPK_STRESS_THREADS	32
#define	HPK_STRESS_TOGGLES	100

uint_t hpk_stress_threads = HPK_STRESS_THREADS;
uint_t hpk_stress_toggles = HPK_STRESS_TOGGLES;

/*
 * Switch a patch on and off while threads on every CPU call the target.
 */
void
hpk_stress_test(ktest_ctx_hdl_t *ctx)
{
	kt_did_t dids[HPK_STRESS_THREADS];
	uint_t nthreads = MIN(MIN((uint_t)ncpus_online, hpk_stress_threads),
	    HPK_STRESS_THREADS);
	hotpatch_hdl_t hdl;
	boolean_t registered;
	int err, cleanup = 0;

	hptgt_spin_stop = B_FALSE;
	hptgt_spin_calls = 0;
	hptgt_spin_bad = 0;
	for (uint_t i = 0; i < nthreads; i++) {
		kthread_t *t = thread_create(NULL, 0, hptgt_spin, NULL,
		    0, &p0, TS_RUN, minclsyspri);
		dids[i] = t->t_did;
	}

	err = hotpatch_register(&hpk_value_desc, &hdl);
	registered = (err == 0);
	for (uint_t i = 0; err == 0 && i < hpk_stress_toggles; i++) {
		err = (i % 2 == 0) ? hotpatch_disable(hdl) :
		    hotpatch_enable(hdl);
	}

	hptgt_spin_stop = B_TRUE;
	for (uint_t i = 0; i < nthreads; i++)
		thread_join(dids[i]);

	if (registered) {
		cleanup = hotpatch_disable(hdl);
		if (cleanup == 0)
			cleanup = hotpatch_unregister(hdl);
	}
	KT_ASSERT0(err, ctx);
	KT_ASSERT0(cleanup, ctx);
	KT_ASSERT3U(hptgt_spin_bad, ==, 0, ctx);
	KT_ASSERT3U(hptgt_spin_calls, >, 0, ctx);
	KT_PASS(ctx);
}

/* A function in genunix, which has no path to open, can be replaced. */
void
hpk_genunix_test(ktest_ctx_hdl_t *ctx)
{
	static const hotpatch_func_t funcs[] = {
		{ "genunix", "ddi_ffs", 0, (hotpatch_funcptr_t)hpk_ffs }
	};
	hotpatch_desc_t desc = {
		.hpd_version = HOTPATCH_VERSION,
		.hpd_name = "hpk_genunix",
		.hpd_modlinkage = &hpk_modlinkage,
		.hpd_funcs = funcs,
		.hpd_nfuncs = 1
	};
	hotpatch_hdl_t hdl;
	uint_t before;

	KT_ASSERT0(hotpatch_register(&desc, &hdl), ctx);
	before = hpk_ffs_calls;
	KT_ASSERT3SG(ddi_ffs(0x10), ==, 5, ctx, out);
	KT_ASSERT3UG(hpk_ffs_calls, >, before, ctx, out);
	KT_ASSERT0G(hotpatch_disable(hdl), ctx, out);
	before = hpk_ffs_calls;
	KT_ASSERT3SG(ddi_ffs(0x10), ==, 5, ctx, out);
	KT_ASSERT3UG(hpk_ffs_calls, ==, before, ctx, out);
	KT_ASSERT0(hotpatch_unregister(hdl), ctx);
	KT_PASS(ctx);
	return;
out:
	(void) hpk_release(hdl);
}

static void
hpk_idle(void)
{
}

/*
 * Put idle_cpu() back, bring CPU c online unless it is -1, and have every idle
 * thread leave hptgt_idle(), whose module can be unloaded after the test.
 */
static int
hpk_idle_restore(void (*saved)(void), processorid_t c)
{
	int err = 0, st;

	ASSERT(MUTEX_HELD(&cpu_lock));

	idle_cpu = saved;
	hptgt_idle_stop = B_TRUE;
	if (c != -1)
		err = p_online_internal_locked(c, P_ONLINE, &st);
	pause_cpus(NULL, NULL);
	start_cpus();
	return (err);
}

/*
 * Quiesce a CPU, with hptgt_idle() as its idle loop, and return its ID, or -1
 * if none can be. A CPU that was already offline would run hptgt_idle()
 * too, and pausing CPUs wouldn't get it out, so there must be none.
 */
static processorid_t
hpk_idle_offline(void (*saved)(void))
{
	ASSERT(MUTEX_HELD(&cpu_lock));

	if (ncpus_online != ncpus)
		return (-1);

	hptgt_idle_stop = B_FALSE;
	idle_cpu = hptgt_idle;
	for (processorid_t c = 0; c < max_ncpus; c++) {
		int st;

		if (p_online_internal_locked(c, P_STATUS, &st) != 0 ||
		    st != P_ONLINE ||
		    p_online_internal_locked(c, P_OFFLINE, &st) != 0) {
			continue;
		}
		/* One that still takes interrupts isn't, and is paused. */
		if ((cpu[c]->cpu_flags & CPU_QUIESCED) != 0)
			return (c);
		(void) p_online_internal_locked(c, P_ONLINE, &st);
	}
	(void) hpk_idle_restore(saved, -1);
	return (-1);
}

/*
 * An offline CPU isn't paused, and one that is running the target keeps the
 * patch from being applied, although no stack has a return address into it.
 */
void
hpk_offline_test(ktest_ctx_hdl_t *ctx)
{
	static const hotpatch_func_t funcs[] = {
		{ HPK_TGT, "hptgt_idle", 0, hpk_idle }
	};
	hotpatch_desc_t desc = {
		.hpd_version = HOTPATCH_VERSION,
		.hpd_name = "hpk_offline",
		.hpd_modlinkage = &hpk_modlinkage,
		.hpd_funcs = funcs,
		.hpd_nfuncs = 1
	};
	void (*saved)(void) = idle_cpu;
	uint_t retries = hotpatch_retries;
	hotpatch_hdl_t hdl;
	processorid_t c;
	boolean_t inside;
	int err, online_err;

	mutex_enter(&cpu_lock);
	c = hpk_idle_offline(saved);
	mutex_exit(&cpu_lock);
	if (c == -1) {
		KT_SKIP(ctx, "needs every CPU online and one that can be "
		    "quiesced");
		return;
	}
	for (uint_t i = 0; i < 100 && !hptgt_idle_inside; i++)
		delay(drv_usectohz(10000));
	inside = hptgt_idle_inside;

	hotpatch_retries = 1;
	err = hotpatch_register(&desc, &hdl);
	hotpatch_retries = retries;

	mutex_enter(&cpu_lock);
	online_err = hpk_idle_restore(saved, c);
	mutex_exit(&cpu_lock);

	if (err == 0) {
		(void) hpk_release(hdl);
	}
	KT_ASSERT(inside, ctx);
	KT_ASSERT3S(err, ==, EBUSY, ctx);
	KT_ASSERT0(online_err, ctx);

	/* The same patch goes in once the CPU is back. */
	KT_ASSERT0(hotpatch_register(&desc, &hdl), ctx);
	KT_ASSERT0(hpk_release(hdl), ctx);
	KT_PASS(ctx);
}
