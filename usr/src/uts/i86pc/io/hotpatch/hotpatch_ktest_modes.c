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
 * hotpatch ktests: fbt discovery, per-function modes and settling,
 * callbacks, and reports.
 */

#include <sys/types.h>
#include <sys/errno.h>
#include <sys/thread.h>
#include <sys/proc.h>
#include <sys/disp.h>
#include <sys/sunddi.h>
#include <sys/ktest.h>
#include <sys/hotpatch.h>

#include "hotpatch_impl.h"
#include "hotpatch_ktest.h"

/* Start a thread in the target module that looks to be at mark. */
static kt_did_t
hpk_mark_start(uintptr_t mark)
{
	kt_did_t did;

	hptgt_park_arm();
	did = thread_create(NULL, 0, hptgt_park_thread, (void *)mark, 0, &p0,
	    TS_RUN, minclsyspri)->t_did;
	hptgt_park_wait();
	return (did);
}

static void
hpk_mark_stop(kt_did_t did)
{
	hptgt_park_release();
	thread_join(did);
}

/*
 * The result of enabling desc while a thread looks to be at fn + off, then
 * of enabling it again once that thread has gone.
 */
void
hpk_mark_try(const hotpatch_desc_t *desc, const char *fn, uintptr_t off,
    int *during, int *after)
{
	uintptr_t addr = modgetsymvalue((char *)fn, 0);
	uint_t retries = hotpatch_retries;
	hotpatch_hdl_t hdl;
	kt_did_t did;

	*during = *after = -1;
	if (addr == 0)
		return;
	did = hpk_mark_start(addr + off);
	hotpatch_retries = 1;
	*during = hotpatch_register(desc, &hdl);
	hotpatch_retries = retries;
	hpk_mark_stop(did);
	if (*during == 0)
		(void) hpk_release(hdl);

	*after = hpk_reg_err(desc);
}

/*
 * A thread partway through fbt's decoding of functions holds off every
 * patch, enabling or disabling, so that no probe site can be found inside a
 * jmp being written. Its first byte counts.
 */
void
hpk_fbt_test(ktest_ctx_hdl_t *ctx)
{
	int dec[2], first[2], prov[2], dis = -1, dis_after = -1;
	uintptr_t addr = modgetsymvalue("fbt_provide_module", 0);
	uint_t retries = hotpatch_retries;
	hotpatch_hdl_t hdl;
	kt_did_t did;
	int reg;

	hpk_mark_try(&hpk_value_desc, "dtrace_instr_size", 4, &dec[0],
	    &dec[1]);
	hpk_mark_try(&hpk_value_desc, "dtrace_instr_size", 0, &first[0],
	    &first[1]);
	hpk_mark_try(&hpk_value_desc, "fbt_provide_module", 4, &prov[0],
	    &prov[1]);

	if ((reg = hotpatch_register(&hpk_value_desc, &hdl)) == 0) {
		did = hpk_mark_start(addr + 4);
		hotpatch_retries = 1;
		dis = hotpatch_disable(hdl);
		hotpatch_retries = retries;
		hpk_mark_stop(did);
		dis_after = hpk_release(hdl);
	}

	KT_ASSERT3S(dec[0], ==, EBUSY, ctx);
	KT_ASSERT0(dec[1], ctx);
	KT_ASSERT3S(first[0], ==, EBUSY, ctx);
	KT_ASSERT0(first[1], ctx);
	KT_ASSERT3S(prov[0], ==, EBUSY, ctx);
	KT_ASSERT0(prov[1], ctx);
	KT_ASSERT0(reg, ctx);
	KT_ASSERT3S(dis, ==, EBUSY, ctx);
	KT_ASSERT0(dis_after, ctx);
	KT_PASS(ctx);
}

static kmutex_t hpk_helper_lock;
static kcondvar_t hpk_helper_cv;
static boolean_t hpk_helper_in, hpk_helper_go, hpk_helper_done;

/* A function a replacement calls, which blocks until released. */
static void __attribute__((noinline))
hpk_helper_wait(void)
{
	mutex_enter(&hpk_helper_lock);
	hpk_helper_in = B_TRUE;
	cv_broadcast(&hpk_helper_cv);
	while (!hpk_helper_go)
		cv_wait(&hpk_helper_cv, &hpk_helper_lock);
	hpk_helper_in = B_FALSE;
	cv_broadcast(&hpk_helper_cv);
	mutex_exit(&hpk_helper_lock);
}

static int
hpk_block_helper(void)
{
	hpk_helper_wait();
	return (2);
}

static void
hpk_helper_thread(void *arg __unused)
{
	(void) hptgt_block();
	mutex_enter(&hpk_helper_lock);
	hpk_helper_done = B_TRUE;
	cv_broadcast(&hpk_helper_cv);
	mutex_exit(&hpk_helper_lock);
	thread_exit();
}

/* Start a thread that calls hptgt_block(), patched to block in the helper. */
static kt_did_t
hpk_helper_start(void)
{
	kt_did_t did;

	mutex_enter(&hpk_helper_lock);
	hpk_helper_go = hpk_helper_done = B_FALSE;
	mutex_exit(&hpk_helper_lock);
	did = thread_create(NULL, 0, hpk_helper_thread, NULL, 0, &p0, TS_RUN,
	    minclsyspri)->t_did;
	clock_t deadline = ddi_get_lbolt() + drv_usectohz(5 * MICROSEC);

	mutex_enter(&hpk_helper_lock);
	while (!hpk_helper_in && cv_timedwait(&hpk_helper_cv, &hpk_helper_lock,
	    deadline) != -1) {
		;
	}
	mutex_exit(&hpk_helper_lock);
	return (did);
}

/*
 * Release the helper thread, wherever it went: if the patch didn't send it
 * to the helper, it is blocked in the original target or already gone.
 */
static boolean_t
hpk_helper_stop(kt_did_t did)
{
	boolean_t reached;

	mutex_enter(&hpk_helper_lock);
	reached = hpk_helper_in;
	hpk_helper_go = B_TRUE;
	cv_broadcast(&hpk_helper_cv);
	while (!hpk_helper_done) {
		mutex_exit(&hpk_helper_lock);
		if (hptgt_blocked())
			hptgt_unblock();
		mutex_enter(&hpk_helper_lock);
		(void) cv_reltimedwait(&hpk_helper_cv, &hpk_helper_lock,
		    drv_usectohz(100000), TR_CLOCK_TICK);
	}
	mutex_exit(&hpk_helper_lock);
	thread_join(did);
	return (reached);
}

/*
 * Each function's mode applies to that function only: an IDLE target with a
 * thread in it holds off a patch that also has an ENTRY one; an ENTRY patch
 * goes in while old code runs and is settled once it stops; a thread in a
 * helper a replacement called holds off the drain; and one in an IDLE
 * replacement holds off disabling a mixed patch.
 */
void
hpk_modes_test(ktest_ctx_hdl_t *ctx)
{
	static const hotpatch_func_t mixed[] = {
		{ HPK_TGT, "hptgt_block", 0, (hotpatch_funcptr_t)hpk_block },
		{ HPK_TGT, "hptgt_value", 0, (hotpatch_funcptr_t)hpk_value, 0,
		    HOTPATCH_F_ENTRY, "test: both copies return a constant" }
	};
	static const hotpatch_func_t entry[] = {
		{ HPK_TGT, "hptgt_block", 0, (hotpatch_funcptr_t)hpk_block, 0,
		    HOTPATCH_F_ENTRY, "test: both copies block and return" }
	};
	static const hotpatch_func_t helper[] = {
		{ HPK_TGT, "hptgt_block", 0,
		    (hotpatch_funcptr_t)hpk_block_helper, 0, HOTPATCH_F_ENTRY,
		    "test: both copies block and return" }
	};
	static const hotpatch_func_t mixed_helper[] = {
		{ HPK_TGT, "hptgt_block", 0,
		    (hotpatch_funcptr_t)hpk_block_helper },
		{ HPK_TGT, "hptgt_value", 0, (hotpatch_funcptr_t)hpk_value, 0,
		    HOTPATCH_F_ENTRY, "test: both copies return a constant" }
	};
	hotpatch_desc_t d = hpk_value_desc;
	uint_t retries = hotpatch_retries;
	hotpatch_hdl_t hdl;
	kt_did_t did;
	int a = -1, b_reg = -1, b_busy = -1, b_settle = -1, c_reg = -1;
	int c_dis = -1, c_unreg = -1, c_rel = -1, d_reg = -1, d_dis = -1;
	int d_rel = -1, d_unreg = -1;
	boolean_t b_early = B_TRUE, b_late = B_FALSE, c_in = B_FALSE;
	boolean_t d_in = B_FALSE;

	hotpatch_retries = 1;

	/* A: an IDLE target in use. */
	d.hpd_funcs = mixed;
	d.hpd_nfuncs = 2;
	did = thread_create(NULL, 0, hpk_block_thread, NULL, 0, &p0, TS_RUN,
	    minclsyspri)->t_did;
	hptgt_wait_blocked();
	a = hotpatch_register(&d, &hdl);
	hptgt_unblock();
	thread_join(did);
	if (a == 0)
		(void) hpk_release(hdl);

	/* B: an ENTRY target in use. */
	d.hpd_funcs = entry;
	d.hpd_nfuncs = 1;
	did = thread_create(NULL, 0, hpk_block_thread, NULL, 0, &p0, TS_RUN,
	    minclsyspri)->t_did;
	hptgt_wait_blocked();
	if ((b_reg = hotpatch_register(&d, &hdl)) == 0) {
		b_early = hotpatch_settled(hdl);
		b_busy = hotpatch_settle(hdl);
	}
	hptgt_unblock();
	thread_join(did);
	if (b_reg == 0) {
		b_settle = hotpatch_settle(hdl);
		b_late = hotpatch_settled(hdl);
		(void) hpk_release(hdl);
	}

	/* C: a helper a replacement called. */
	d.hpd_funcs = helper;
	if ((c_reg = hotpatch_register(&d, &hdl)) == 0) {
		did = hpk_helper_start();
		c_dis = hotpatch_disable(hdl);
		c_unreg = hotpatch_unregister(hdl);
		c_in = hpk_helper_stop(did);
		c_rel = (c_unreg == 0) ? -1 : hpk_release(hdl);
	}

	/* D: an IDLE replacement in use, in a mixed patch. */
	d.hpd_funcs = mixed_helper;
	d.hpd_nfuncs = 2;
	if ((d_reg = hotpatch_register(&d, &hdl)) == 0) {
		did = hpk_helper_start();
		d_dis = hotpatch_disable(hdl);
		d_in = hpk_helper_stop(did);
		if ((d_rel = hotpatch_disable(hdl)) == 0)
			d_unreg = hotpatch_unregister(hdl);
		if (d_unreg != 0)
			(void) hpk_release(hdl);
	}

	hotpatch_retries = retries;

	KT_ASSERT3S(a, ==, EBUSY, ctx);
	KT_ASSERT0(b_reg, ctx);
	KT_ASSERT(!b_early, ctx);
	KT_ASSERT3S(b_busy, ==, EBUSY, ctx);
	KT_ASSERT0(b_settle, ctx);
	KT_ASSERT(b_late, ctx);
	KT_ASSERT0(c_reg, ctx);
	KT_ASSERT(c_in, ctx);
	KT_ASSERT0(c_dis, ctx);
	KT_ASSERT3S(c_unreg, ==, EBUSY, ctx);
	KT_ASSERT0(c_rel, ctx);
	KT_ASSERT0(d_reg, ctx);
	KT_ASSERT(d_in, ctx);
	KT_ASSERT3S(d_dis, ==, EBUSY, ctx);
	KT_ASSERT0(d_rel, ctx);
	KT_ASSERT0(d_unreg, ctx);
	KT_ASSERT3S(hptgt_value(), ==, 1, ctx);
	KT_PASS(ctx);
}

static char hpk_ev[32];
static uint_t hpk_nev;
static int hpk_pre_enable_rv, hpk_pre_disable_rv;
static hotpatch_hdl_t hpk_reenter;
static int hpk_reenter_err;

static void
hpk_ev_add(char c)
{
	if (hpk_nev < sizeof (hpk_ev) - 1)
		hpk_ev[hpk_nev++] = c;
	hpk_ev[hpk_nev] = '\0';
}

static void
hpk_ev_reset(void)
{
	hpk_nev = 0;
	hpk_ev[0] = '\0';
}

static int
hpk_cb_pre_enable(void *arg __unused)
{
	hpk_ev_add('E');
	if (hpk_reenter != NULL)
		hpk_reenter_err = hotpatch_enable(hpk_reenter);
	return (hpk_pre_enable_rv);
}

static void
hpk_cb_post_enable(void *arg __unused)
{
	hpk_ev_add('e');
}

static int
hpk_cb_pre_disable(void *arg __unused)
{
	hpk_ev_add('D');
	return (hpk_pre_disable_rv);
}

static void
hpk_cb_post_disable(void *arg __unused)
{
	hpk_ev_add('d');
}

static void
hpk_cb_drained(void *arg __unused)
{
	hpk_ev_add('x');
}

static const hotpatch_callbacks_t hpk_cbs = {
	.hcb_pre_enable = hpk_cb_pre_enable,
	.hcb_post_enable = hpk_cb_post_enable,
	.hcb_pre_disable = hpk_cb_pre_disable,
	.hcb_post_disable = hpk_cb_post_disable,
	.hcb_drained = hpk_cb_drained
};

/* How one step went: its error, the callbacks it ran and the target. */
typedef struct hpk_step {
	int	hks_err;
	int	hks_value;
	char	hks_ev[sizeof (hpk_ev)];
} hpk_step_t;

static void
hpk_step(hpk_step_t *st, int err)
{
	st->hks_err = err;
	st->hks_value = hptgt_value();
	(void) strlcpy(st->hks_ev, hpk_ev, sizeof (st->hks_ev));
	hpk_ev_reset();
}

#define	HPK_STEP_ASSERT(st, err, ev, value)	do {		\
	KT_ASSERT3S((st).hks_err, ==, (err), ctx);		\
	KT_ASSERT0(strcmp((st).hks_ev, (ev)), ctx);		\
	KT_ASSERT3S((st).hks_value, ==, (value), ctx);		\
} while (0)

/*
 * Callbacks run in order, a failed pre-callback stops the change, a failed
 * enable is compensated once, drained runs once the module is idle, and a
 * NO_REVERT patch can't be disabled. Each step records the callbacks that
 * ran: E and e for pre- and post-enable, D and d for pre- and post-disable,
 * and x for drained.
 */
void
hpk_callbacks_test(ktest_ctx_hdl_t *ctx)
{
	static const hotpatch_func_t helper[] = {
		{ HPK_TGT, "hptgt_block", 0,
		    (hotpatch_funcptr_t)hpk_block_helper, 0, HOTPATCH_F_ENTRY,
		    "test: both copies block and return" }
	};
	hotpatch_desc_t d = hpk_value_desc;
	hotpatch_hdl_t hdl, b = NULL;
	hpk_step_t reg = { -1 }, dis = { -1 }, prefail = { -1 }, comp = { -1 };
	hpk_step_t predis = { -1 }, norevert = { -1 };
	hpk_step_t drain1 = { -1 }, drain2 = { -1 }, drain3 = { -1 };
	int norevert_rel = -1;
	kt_did_t did;

	d.hpd_callbacks = &hpk_cbs;
	hpk_pre_enable_rv = hpk_pre_disable_rv = 0;
	hpk_reenter = NULL;
	hpk_reenter_err = -1;

	/* In order, for an IDLE patch. */
	hpk_ev_reset();
	hpk_step(&reg, hotpatch_register(&d, &hdl));
	if (reg.hks_err == 0) {
		hpk_step(&dis, hotpatch_disable(hdl));
		if (hotpatch_unregister(hdl) != 0)
			(void) hpk_release(hdl);
	}

	/* A failed pre-enable changes nothing. */
	hpk_ev_reset();
	hpk_pre_enable_rv = EIO;
	hpk_step(&prefail, hpk_reg_err(&d));
	hpk_pre_enable_rv = 0;

	/* A redirect that fails after pre-enable is compensated once. */
	hotpatch_inject_patch = d.hpd_name;
	hotpatch_inject = HP_INJ_STALE;
	hpk_step(&comp, hpk_reg_err(&d));
	hotpatch_inject = 0;
	hotpatch_inject_patch = NULL;

	/* A failed pre-disable leaves the patch enabled. */
	if (hotpatch_register(&d, &hdl) == 0) {
		hpk_ev_reset();
		hpk_pre_disable_rv = EIO;
		hpk_step(&predis, hotpatch_disable(hdl));
		hpk_pre_disable_rv = 0;
		(void) hpk_release(hdl);
	}

	/* NO_REVERT; injection lets the test remove it afterwards. */
	d.hpd_flags = HOTPATCH_NO_REVERT;
	if (hotpatch_register(&d, &hdl) == 0) {
		hpk_ev_reset();
		hpk_step(&norevert, hotpatch_disable(hdl));
		hotpatch_inject_patch = d.hpd_name;
		hotpatch_inject = HP_INJ_REVERT;
		norevert_rel = hpk_release(hdl);
		hotpatch_inject = 0;
		hotpatch_inject_patch = NULL;
	}
	d.hpd_flags = 0;

	/* Drained runs once, when the module is idle. */
	d.hpd_funcs = helper;
	if (hotpatch_register(&d, &hdl) == 0) {
		did = hpk_helper_start();
		hpk_ev_reset();
		hpk_step(&drain1, hotpatch_disable(hdl));
		(void) hpk_helper_stop(did);
		hpk_step(&drain2, hotpatch_disable(hdl));
		hpk_step(&drain3, hotpatch_disable(hdl));
		(void) hpk_release(hdl);
	}
	d.hpd_funcs = hpk_value_desc.hpd_funcs;

	/* A callback can't start another operation. */
	if (hotpatch_register(&hpk_value_desc, &b) == 0 &&
	    hotpatch_disable(b) == 0) {
		hotpatch_desc_t d2 = d;
		static const hotpatch_func_t other[] = {
			{ HPK_TGT, "hptgt_call_static", 0,
			    (hotpatch_funcptr_t)hpk_static_value }
		};

		d2.hpd_name = "hpk_reenter";
		d2.hpd_funcs = other;
		hpk_reenter = b;
		if (hotpatch_register(&d2, &hdl) == 0)
			(void) hpk_release(hdl);
		hpk_reenter = NULL;
	}
	if (b != NULL)
		(void) hpk_release(b);

	HPK_STEP_ASSERT(reg, 0, "Ee", 2);
	HPK_STEP_ASSERT(dis, 0, "Ddx", 1);
	HPK_STEP_ASSERT(prefail, EIO, "E", 1);
	HPK_STEP_ASSERT(comp, ESTALE, "Ed", 1);
	HPK_STEP_ASSERT(predis, EIO, "D", 2);
	HPK_STEP_ASSERT(norevert, EPERM, "", 2);
	KT_ASSERT0(norevert_rel, ctx);
	HPK_STEP_ASSERT(drain1, 0, "Dd", 1);
	HPK_STEP_ASSERT(drain2, 0, "x", 1);
	HPK_STEP_ASSERT(drain3, 0, "", 1);
	KT_ASSERT3S(hpk_reenter_err, ==, EDEADLK, ctx);
	KT_PASS(ctx);
}

/* Wait up to two seconds for the logging thread to take a sample. */
static boolean_t
hpk_sample_taken(const hotpatch_sample_t *s)
{
	for (uint_t i = 0; i < 40 && s->hsm_state != HSM_FREE; i++)
		delay(drv_usectohz(50000));
	return (s->hsm_state == HSM_FREE);
}

/*
 * A report never waits: one that finds its condition's sample still being
 * written counts a drop and returns. Published samples are taken by the
 * logging thread, and a patch can go away with one pending.
 */
void
hpk_report_test(ktest_ctx_hdl_t *ctx)
{
	static const hotpatch_cond_t conds[] = {
		{ "test-report", "test report" }
	};
	hotpatch_desc_t d = hpk_value_desc;
	hotpatch_condstat_t *cs, *unk;
	hotpatch_hdl_t hdl;
	uint64_t busy_count, busy_dropped, busy_reports;
	uint64_t taken_count, unk_count, unk_reports;
	uint32_t busy_state;
	boolean_t taken;
	int rel;

	d.hpd_conds = conds;
	d.hpd_nconds = 1;
	KT_ASSERT0(hotpatch_register(&d, &hdl), ctx);
	cs = &hdl->hp_cstat[0];
	unk = &hdl->hp_cstat[1];

	cs->hc_sample.hsm_state = HSM_BUSY;
	hotpatch_report(hdl, 0);
	busy_count = cs->hc_count;
	busy_dropped = cs->hc_dropped;
	busy_reports = hdl->hp_reports;
	busy_state = cs->hc_sample.hsm_state;
	cs->hc_sample.hsm_state = HSM_FREE;

	hotpatch_report(hdl, 0);
	taken_count = cs->hc_count;
	taken = hpk_sample_taken(&cs->hc_sample);

	hotpatch_report(hdl, 99);
	unk_count = unk->hc_count;
	unk_reports = hdl->hp_reports;

	/* Leave the last sample pending as the patch goes away. */
	hotpatch_report(hdl, 0);
	rel = hpk_release(hdl);
	delay(drv_usectohz(1500000));

	KT_ASSERT3U(busy_count, ==, 1, ctx);
	KT_ASSERT3U(busy_dropped, ==, 1, ctx);
	KT_ASSERT3U(busy_reports, ==, 1, ctx);
	KT_ASSERT3U(busy_state, ==, HSM_BUSY, ctx);
	KT_ASSERT3U(taken_count, ==, 2, ctx);
	KT_ASSERT(taken, ctx);
	KT_ASSERT3U(unk_count, ==, 1, ctx);
	KT_ASSERT3U(unk_reports, ==, 3, ctx);
	KT_ASSERT0(rel, ctx);
	KT_PASS(ctx);
}
