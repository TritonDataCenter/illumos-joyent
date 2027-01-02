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
 * hotpatch ktests: what a descriptor may ask for, and the checks made before
 * a patch is registered or switched: eligibility, reservations, verification
 * records and qualification profiles.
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
#include <sys/ktest.h>
#include <sys/utsname.h>
#include <sys/elf.h>
#include <sys/kobj.h>
#include <sys/avintr.h>
#include <sys/hotpatch.h>

#include "hotpatch_impl.h"
#include "hotpatch_ktest.h"

/*
 * A target that doesn't exist, belongs to hotpatch or to the patch module, or
 * is already redirected is refused, and so is a second patch of the same
 * name or another descriptor version.
 */
void
hpk_reject_test(ktest_ctx_hdl_t *ctx)
{
	hotpatch_desc_t bad = hpk_value_desc;
	hotpatch_hdl_t hdl, hdl2;
	int err;

	KT_ASSERT3S(hpk_try(HPK_TGT, "hptgt_nonexistent", 0, hpk_value), ==,
	    ENOENT, ctx);
	KT_ASSERT3S(hpk_try(HPK_TGT, "hptgt_value", 2, hpk_value), ==,
	    ENOENT, ctx);
	KT_ASSERT3S(hpk_try("drv/hotpatch", "hotpatch_register", 0,
	    hpk_value), ==, EPERM, ctx);
	KT_ASSERT3S(hpk_try("misc/ktest/hotpatch_ktest", "hpk_value", 0,
	    hpk_static_value), ==, EINVAL, ctx);
	KT_ASSERT3S(hpk_try("nopath", "hptgt_value", 0, hpk_value), ==,
	    EINVAL, ctx);
	/* The replacement has to be a function in the patch module. */
	KT_ASSERT3S(hpk_try(HPK_TGT, "hptgt_value", 0, hptgt_block), ==,
	    EINVAL, ctx);

	bad.hpd_version = HOTPATCH_VERSION + 1;
	KT_ASSERT3S(hpk_reg_err(&bad), ==, ENOTSUP, ctx);

	KT_ASSERT0(hotpatch_register(&hpk_value_desc, &hdl), ctx);
	err = hotpatch_register(&hpk_value_desc, &hdl2);
	KT_ASSERT3SG(err, ==, EEXIST, ctx, out);
	/* A second patch for an already redirected function. */
	err = hpk_try(HPK_TGT, "hptgt_value", 0, hpk_static_value);
	KT_ASSERT3SG(err, ==, EBUSY, ctx, out);
	KT_ASSERT0G(hotpatch_disable(hdl), ctx, out);
	KT_ASSERT0(hotpatch_unregister(hdl), ctx);
	KT_PASS(ctx);
	return;
out:
	(void) hpk_release(hdl);
}

/*
 * A descriptor the framework can't accept is refused before anything is
 * resolved, held or written.
 */
void
hpk_abi_test(ktest_ctx_hdl_t *ctx)
{
	static const hotpatch_func_t entry_nowhy[] = {
		{ HPK_TGT, "hptgt_value", 0, (hotpatch_funcptr_t)hpk_value, 0,
		    HOTPATCH_F_ENTRY, NULL }
	};
	static const hotpatch_func_t badflag[] = {
		{ HPK_TGT, "hptgt_value", 0, (hotpatch_funcptr_t)hpk_value, 0,
		    0x80, NULL }
	};
	static const hotpatch_cond_t dupconds[] = {
		{ "same", "first" }, { "same", "second" }
	};
	static const hotpatch_cond_t badid[] = { { "Bad Id", "spaces" } };
	hotpatch_cond_t conds[] = { { "test-cond", "test condition" } };
	struct modctl *ctl = mod_getctl(&hpk_modlinkage);
	int nenabled = ctl->mod_nenabled;
	hotpatch_desc_t d;
	hotpatch_hdl_t hdl;

#define	HPK_REJECT(field, value, want)	do {			\
	d = hpk_value_desc;					\
	d.field = (value);					\
	KT_ASSERT3S(hpk_reg_err(&d), ==, (want), ctx);		\
} while (0)

	HPK_REJECT(hpd_version, HOTPATCH_VERSION - 1, ENOTSUP);
	HPK_REJECT(hpd_name, NULL, EINVAL);
	HPK_REJECT(hpd_name, "", EINVAL);
	HPK_REJECT(hpd_nfuncs, 0, EINVAL);
	HPK_REJECT(hpd_funcs, NULL, EINVAL);
	HPK_REJECT(hpd_flags, 0x80, ENOTSUP);
	HPK_REJECT(hpd_funcs, entry_nowhy, EINVAL);
	HPK_REJECT(hpd_funcs, badflag, ENOTSUP);
	HPK_REJECT(hpd_nsyms, 1, EINVAL);
	HPK_REJECT(hpd_nquiesce, 1, EINVAL);
	HPK_REJECT(hpd_nconds, 1, EINVAL);
	HPK_REJECT(hpd_nquals, 1, EINVAL);
	HPK_REJECT(hpd_nrecords, 1, EINVAL);

	d = hpk_value_desc;
	d.hpd_conds = dupconds;
	d.hpd_nconds = 2;
	KT_ASSERT3S(hpk_reg_err(&d), ==, EINVAL, ctx);
	d.hpd_conds = badid;
	d.hpd_nconds = 1;
	KT_ASSERT3S(hpk_reg_err(&d), ==, EINVAL, ctx);
#undef	HPK_REJECT

	KT_ASSERT3S(ctl->mod_nenabled, ==, nenabled, ctx);
	KT_ASSERT3S(hptgt_value(), ==, 1, ctx);

	/* What a descriptor points to is copied, so it can go away. */
	d = hpk_value_desc;
	d.hpd_conds = conds;
	d.hpd_nconds = 1;
	KT_ASSERT0(hotpatch_register(&d, &hdl), ctx);
	bzero(conds, sizeof (conds));
	bzero(&d, sizeof (d));
	KT_ASSERT3SG(hptgt_value(), ==, 2, ctx, out);
	/* A report with an index past the table is still counted. */
	hotpatch_report(hdl, 0);
	hotpatch_report(hdl, 99);
	KT_ASSERT0G(hotpatch_disable(hdl), ctx, out);
	KT_ASSERT0(hotpatch_unregister(hdl), ctx);
	KT_ASSERT3S(ctl->mod_nenabled, ==, nenabled, ctx);
	KT_PASS(ctx);
	return;
out:
	(void) hpk_release(hdl);
}

/*
 * Functions the switch depends on, cloned functions, empty symbols, bytes
 * another patch covers, replacements that jump out of themselves and entry
 * functions that jump back into their first bytes are refused before
 * anything is written.
 */
void
hpk_eligible_test(ktest_ctx_hdl_t *ctx)
{
	static const hotpatch_func_t loop[] = {
		{ HPK_TGT, "hptgt_loop", 0, (hotpatch_funcptr_t)hpk_value, 0,
		    HOTPATCH_F_ENTRY, "test: never enabled" }
	};
	const hotpatch_quiesce_t nosize[] = { { HPK_TGT, "hptgt_nosize", 0 } };
	const hotpatch_quiesce_t engine[] = { { "unix", "xc_serv", 0 } };
	hotpatch_desc_t d = hpk_value_desc;
	hotpatch_hdl_t hdl;
	int err;

	KT_ASSERT3S(hpk_try("unix", "xc_serv", 0, hpk_value), ==, EPERM, ctx);
	KT_ASSERT3S(hpk_try("unix", "pause_cpus", 0, hpk_value), ==, EPERM,
	    ctx);
	KT_ASSERT3S(hpk_try("drv/dtrace", "dtrace_probe", 0, hpk_value), ==,
	    EPERM, ctx);
	KT_ASSERT3S(hpk_try("unix", "nmiint", 0, hpk_value), ==, EPERM, ctx);
	/* A label inside a denied function, and an alias of one. */
	KT_ASSERT3S(hpk_try("unix", "sr_sup", 0, hpk_value), ==, EPERM, ctx);
	KT_ASSERT3S(hpk_try("unix", "bcopy_altentry", 0, hpk_value), ==, EPERM,
	    ctx);
	KT_ASSERT3S(hpk_try(HPK_TGT, "hptgt_clone", 0, hpk_value), ==, ENOTSUP,
	    ctx);
	KT_ASSERT3S(hpk_try(HPK_TGT, "hptgt_nosize", 0, hpk_value), ==, EINVAL,
	    ctx);
	KT_ASSERT3S(hptgt_clone(), ==, 1, ctx);
	KT_ASSERT3S(hpk_try(HPK_TGT, "hptgt_value", 0, hpk_jump_out), ==,
	    EINVAL, ctx);
	KT_ASSERT3S(hpk_try(HPK_TGT, "hptgt_value", 0, hpk_jump_reg), ==,
	    EINVAL, ctx);

	/* The loop only matters to a patch that leaves threads in it. */
	d.hpd_funcs = loop;
	KT_ASSERT3S(hpk_reg_err(&d), ==, ENOTSUP, ctx);
	d.hpd_funcs = hpk_value_funcs;
	KT_ASSERT0(hpk_try(HPK_TGT, "hptgt_loop", 0, hpk_value), ctx);

	d.hpd_quiesce = nosize;
	d.hpd_nquiesce = 1;
	KT_ASSERT3S(hpk_reg_err(&d), ==, EINVAL, ctx);
	d.hpd_quiesce = engine;
	KT_ASSERT3S(hpk_reg_err(&d), ==, EPERM, ctx);

	/* A disabled patch still owns its bytes. */
	KT_ASSERT0(hotpatch_register(&hpk_value_desc, &hdl), ctx);
	KT_ASSERT0G(hotpatch_disable(hdl), ctx, out);
	err = hpk_try(HPK_TGT, "hptgt_value", 0, hpk_static_value);
	KT_ASSERT3SG(err, ==, EBUSY, ctx, out);
	KT_ASSERT0(hotpatch_unregister(hdl), ctx);
	KT_ASSERT0(hpk_try(HPK_TGT, "hptgt_value", 0, hpk_static_value), ctx);
	KT_ASSERT3S(hptgt_value(), ==, 1, ctx);
	KT_PASS(ctx);
	return;
out:
	(void) hpk_release(hdl);
}

/*
 * An attempt that meets a CPU in a high-level interrupt handler, a CPU that
 * never arrives, text someone else changed, or that runs out of time checking
 * stacks changes nothing, and leaves no hold behind.
 */
void
hpk_inject_test(ktest_ctx_hdl_t *ctx)
{
	struct modctl *ctl = mod_getctl(&hpk_modlinkage);
	int nenabled = ctl->mod_nenabled;
	int pil_err, time_err, stale_err, big_err, dis_err = 0, cleanup = 0;
	int err, during = 0, after;
	hotpatch_stats_t st = { 0 };
	hotpatch_hdl_t hdl;

	hotpatch_inject_patch = hpk_value_desc.hpd_name;
	hotpatch_inject = HP_INJ_PIL;
	pil_err = hpk_reg_err(&hpk_value_desc);
	hotpatch_inject = HP_INJ_TIMEOUT;
	time_err = hpk_reg_err(&hpk_value_desc);
	hotpatch_inject = HP_INJ_STALE;
	stale_err = hpk_reg_err(&hpk_value_desc);
	hotpatch_inject = HP_INJ_BUDGET;
	big_err = hpk_reg_err(&hpk_value_desc);
	hotpatch_inject = 0;

	if ((err = hotpatch_register(&hpk_value_desc, &hdl)) == 0) {
		hotpatch_inject = HP_INJ_PIL;
		dis_err = hotpatch_disable(hdl);
		hotpatch_inject = 0;
		during = hptgt_value();
		hotpatch_get_stats(hdl, &st);
		if ((cleanup = hotpatch_disable(hdl)) == 0)
			cleanup = hotpatch_unregister(hdl);
	}
	hotpatch_inject_patch = NULL;
	after = hptgt_value();

	KT_ASSERT3S(pil_err, ==, EAGAIN, ctx);
	KT_ASSERT3S(time_err, ==, ETIME, ctx);
	KT_ASSERT3S(stale_err, ==, ESTALE, ctx);
	KT_ASSERT3S(big_err, ==, E2BIG, ctx);
	KT_ASSERT0(err, ctx);
	KT_ASSERT0(cleanup, ctx);
	KT_ASSERT3S(dis_err, ==, EAGAIN, ctx);
	KT_ASSERT3S(during, ==, 2, ctx);
	KT_ASSERT3S(after, ==, 1, ctx);
	KT_ASSERT3S(ctl->mod_nenabled, ==, nenabled, ctx);
	/* The enable may have been retried; the injected disable wasn't. */
	KT_ASSERT3U(st.hpst_attempts, >=, 2, ctx);
	KT_ASSERT3S(st.hpst_pause, >, 0, ctx);
	KT_ASSERT3S(st.hpst_pause_max, >=, st.hpst_pause, ctx);
	KT_ASSERT3S(st.hpst_acquire + st.hpst_scan + st.hpst_rendezvous +
	    st.hpst_release, <=, st.hpst_pause, ctx);
	KT_ASSERT3U(st.hpst_words, >, 0, ctx);
	KT_PASS(ctx);
}

static hotpatch_hdl_t hpk_rsv_hdl;
static volatile int hpk_rsv_err;

static void
hpk_rsv_thread(void *arg __unused)
{
	hpk_rsv_err = hotpatch_enable(hpk_rsv_hdl);
	thread_exit();
}

/*
 * While one operation waits for a thread to leave its target, another is
 * refused, the registry can still be read, and the disabled patch being
 * enabled can't be unregistered. This thread owns both handles throughout.
 */
void
hpk_reserve_test(ktest_ctx_hdl_t *ctx)
{
	static const hotpatch_func_t funcs[] = {
		{ HPK_TGT, "hptgt_block", 0, (hotpatch_funcptr_t)hpk_block }
	};
	static hotpatch_desc_t desc = {
		.hpd_version = HOTPATCH_VERSION,
		.hpd_name = "hpk_reserve",
		.hpd_modlinkage = &hpk_modlinkage,
		.hpd_funcs = funcs,
		.hpd_nfuncs = 1
	};
	uint_t retries = hotpatch_retries;
	int a_err, b_err, enable_err = -1, unreg_err = -1;
	int a_clean = 0, b_clean = 0;
	boolean_t began = B_FALSE, readable = B_FALSE;
	hotpatch_hdl_t a = NULL, b = NULL;
	kt_did_t blocker, worker;

	if ((a_err = hotpatch_register(&desc, &a)) == 0)
		a_err = hotpatch_disable(a);
	if ((b_err = hotpatch_register(&hpk_value_desc, &b)) == 0)
		b_err = hotpatch_disable(b);
	if (a_err != 0 || b_err != 0)
		goto cleanup;

	blocker = thread_create(NULL, 0, hpk_block_thread, NULL, 0, &p0,
	    TS_RUN, minclsyspri)->t_did;
	hptgt_wait_blocked();

	hotpatch_retries = 100;
	hpk_rsv_hdl = a;
	hpk_rsv_err = -1;
	worker = thread_create(NULL, 0, hpk_rsv_thread, NULL, 0, &p0, TS_RUN,
	    minclsyspri)->t_did;
	for (uint_t i = 0; i < 500 && !began; i++) {
		delay(drv_usectohz(10000));
		mutex_enter(&hotpatch_lock);
		began = (hotpatch_op_hp == a);
		mutex_exit(&hotpatch_lock);
	}

	if (began) {
		enable_err = hotpatch_enable(b);
		if (mutex_tryenter(&hotpatch_lock)) {
			readable = B_TRUE;
			mutex_exit(&hotpatch_lock);
		}
		unreg_err = hotpatch_unregister(a);
	}

	hptgt_unblock();
	thread_join(blocker);
	thread_join(worker);
	hotpatch_retries = retries;

cleanup:
	if (a != NULL && unreg_err != 0 && (a_clean = hotpatch_disable(a)) == 0)
		a_clean = hotpatch_unregister(a);
	if (b != NULL && (b_clean = hotpatch_disable(b)) == 0)
		b_clean = hotpatch_unregister(b);

	KT_ASSERT0(a_err, ctx);
	KT_ASSERT0(b_err, ctx);
	KT_ASSERT(began, ctx);
	KT_ASSERT3S(enable_err, ==, EAGAIN, ctx);
	KT_ASSERT(readable, ctx);
	KT_ASSERT3S(unreg_err, ==, EBUSY, ctx);
	KT_ASSERT0(hpk_rsv_err, ctx);
	KT_ASSERT0(a_clean, ctx);
	KT_ASSERT0(b_clean, ctx);
	KT_PASS(ctx);
}

#define	HPK_QUAL_MAX	8

static const char *hpk_qual_nmi[HPK_QUAL_MAX + 1];
static const char *hpk_qual_mods[HPK_QUAL_MAX + 1];
static hotpatch_qual_t hpk_qual;

/*
 * A qualification for this machine as it is now: its NMI handlers and
 * machine-check modules. There is room for one more of each, for tests to add.
 */
static const hotpatch_qual_t *
hpk_live_qual(void)
{
	struct modctl *mcp = &modules;
	uint_t nnmi = 0, nmods = 0;
	ulong_t off;

	for (struct autovec *av = nmivect; av != NULL && nnmi < HPK_QUAL_MAX;
	    av = av->av_link) {
		char *name = kobj_getsymname((uintptr_t)av->av_vector, &off);

		if (name != NULL && off == 0)
			hpk_qual_nmi[nnmi++] = name;
	}
	mutex_enter(&mod_lock);
	do {
		const char *name = mcp->mod_modname;

		if (mcp->mod_loaded != 0 && name != NULL &&
		    nmods < HPK_QUAL_MAX && hotpatch_is_mcmod(name)) {
			hpk_qual_mods[nmods++] = name;
		}
	} while ((mcp = mcp->mod_next) != &modules);
	mutex_exit(&mod_lock);

	hpk_qual.hqf_id = "ktest";
	hpk_qual.hqf_nmi = hpk_qual_nmi;
	hpk_qual.hqf_nnmi = nnmi;
	hpk_qual.hqf_mcmods = hpk_qual_mods;
	hpk_qual.hqf_nmcmods = nmods;
	return (&hpk_qual);
}

/*
 * A qualified patch goes in only while the NMI handlers and machine-check
 * modules are exactly those of one of its profiles.
 */
void
hpk_qualify_test(ktest_ctx_hdl_t *ctx)
{
	const hotpatch_qual_t *live = hpk_live_qual();
	uint_t nnmi = live->hqf_nnmi, nmods = live->hqf_nmcmods;
	hotpatch_desc_t d = hpk_value_desc;
	hotpatch_qual_t q, qs[3];
	static const char *bad_nmi[] = { "hpk_no_such_handler" };
	static const char *other_nmi[] = { "ddi_ffs" };
	hotpatch_hdl_t hdl;
	uint_t multi_match = 0;
	int multi_value = 0;
	int good, nmi_missing = 0, nmi_extra, unknown, mod_missing = 0;
	int mod_extra, mod_dup = 0, multi, none, dup_id, split;

	KT_ASSERT3U(nnmi, >, 0, ctx);
	KT_ASSERT3U(nmods, >, 0, ctx);

	d.hpd_quals = live;
	d.hpd_nquals = 1;
	if ((good = hotpatch_register(&d, &hdl)) == 0) {
		good = (hptgt_value() == 2) ? 0 : -1;
		(void) hpk_release(hdl);
	}

	q = *live;
	d.hpd_quals = &q;
	q.hqf_nnmi = nnmi - 1;
	nmi_missing = hpk_reg_err(&d);
	q.hqf_nnmi = nnmi + 1;
	hpk_qual_nmi[nnmi] = "ddi_ffs";
	nmi_extra = hpk_reg_err(&d);
	hpk_qual_nmi[nnmi] = "hpk_no_such_handler";
	unknown = hpk_reg_err(&d);

	q = *live;
	q.hqf_nmcmods = nmods - 1;
	mod_missing = hpk_reg_err(&d);
	q.hqf_nmcmods = nmods + 1;
	hpk_qual_mods[nmods] = "cpu.hpk_none";
	mod_extra = hpk_reg_err(&d);
	hpk_qual_mods[nmods] = hpk_qual_mods[0];
	mod_dup = hpk_reg_err(&d);

	/*
	 * Several profiles: one that can't match, one naming a handler that
	 * doesn't exist, and the live one. The live one is the one matched.
	 */
	qs[0] = *live;
	qs[0].hqf_id = "ktest-other";
	qs[0].hqf_nmcmods = nmods - 1;
	qs[1] = *live;
	qs[1].hqf_id = "ktest-missing";
	qs[1].hqf_nmi = bad_nmi;
	qs[1].hqf_nnmi = 1;
	qs[2] = *live;
	d.hpd_quals = qs;
	d.hpd_nquals = 3;
	if ((multi = hotpatch_register(&d, &hdl)) == 0) {
		multi_match = hdl->hp_qmatch;
		multi_value = hptgt_value();
		(void) hpk_release(hdl);
	}
	d.hpd_nquals = 2;
	none = hpk_reg_err(&d);
	d.hpd_nquals = 3;
	qs[1].hqf_id = qs[2].hqf_id;
	dup_id = hpk_reg_err(&d);

	/* One profile matches only the MC modules, the other only the NMIs. */
	qs[0] = *live;
	qs[0].hqf_id = "ktest-mc";
	qs[0].hqf_nmi = other_nmi;
	qs[0].hqf_nnmi = 1;
	qs[1] = *live;
	qs[1].hqf_id = "ktest-nmi";
	qs[1].hqf_nmcmods = nmods - 1;
	d.hpd_nquals = 2;
	split = hpk_reg_err(&d);

	KT_ASSERT0(good, ctx);
	KT_ASSERT3S(nmi_missing, ==, ENOTSUP, ctx);
	KT_ASSERT3S(nmi_extra, ==, ENOTSUP, ctx);
	KT_ASSERT3S(unknown, ==, ENOTSUP, ctx);
	KT_ASSERT0(multi, ctx);
	KT_ASSERT3U(multi_match, ==, 3, ctx);
	KT_ASSERT3S(multi_value, ==, 2, ctx);
	KT_ASSERT3S(none, ==, ENOTSUP, ctx);
	KT_ASSERT3S(dup_id, ==, EINVAL, ctx);
	KT_ASSERT3S(split, ==, ENOTSUP, ctx);
	KT_ASSERT3S(mod_missing, ==, ENOTSUP, ctx);
	KT_ASSERT3S(mod_extra, ==, ENOTSUP, ctx);
	KT_ASSERT3S(mod_dup, ==, EINVAL, ctx);
	KT_ASSERT3S(hptgt_value(), ==, 1, ctx);
	KT_PASS(ctx);
}

/* As hp-records writes them, from the bytes the assembler produces. */
static const uint8_t hpk_plain_bytes[] = {
	0x55,				/* pushq %rbp */
	0x48, 0x89, 0xe5,		/* movq %rsp, %rbp */
	0xb8, 0x01, 0x00, 0x00, 0x00,	/* movl $1, %eax */
	0x5d,				/* popq %rbp */
	0xc3				/* ret */
};

static const uint8_t hpk_reloc_bytes[] = {
	0x55,				/* pushq %rbp */
	0x48, 0x89, 0xe5,		/* movq %rsp, %rbp */
	0xe8, 0x00, 0x00, 0x00, 0x00,	/* call membar_consumer */
	0x8b, 0x05,			/* movl hptgt_rec_data(%rip), %eax */
	0x00, 0x00, 0x00, 0x00,
	0x5d,				/* popq %rbp */
	0xc3				/* ret */
};

static const hotpatch_reloc_t hpk_relocs[] = {
	{ 5, R_AMD64_PC32, HOTPATCH_RF_EXTERN, 0, "membar_consumer", 0, -4 },
	{ 11, R_AMD64_PC32, 0, 0, "hptgt_rec_data", 0, -4 }
};

static const hotpatch_record_t hpk_records[] = {
	{ HPK_TGT, "hptgt_rec_plain", 0, sizeof (hpk_plain_bytes),
	    hpk_plain_bytes, NULL, 0 },
	{ HPK_TGT, "hptgt_rec_reloc", 0, sizeof (hpk_reloc_bytes),
	    hpk_reloc_bytes, hpk_relocs, ARRAY_SIZE(hpk_relocs) }
};

/*
 * A target is let in only if it matches the record made from its module
 * file: its bytes, every relocated field, and the platform.
 */
void
hpk_verify_test(ktest_ctx_hdl_t *ctx)
{
	static const hotpatch_func_t plain_funcs[] = {
		{ HPK_TGT, "hptgt_rec_plain", 0, (hotpatch_funcptr_t)hpk_value }
	};
	static const hotpatch_func_t reloc_funcs[] = {
		{ HPK_TGT, "hptgt_rec_reloc", 0, (hotpatch_funcptr_t)hpk_value }
	};
	const hotpatch_record_t *vrec = &hpk_records[0];
	const hotpatch_record_t *brec = &hpk_records[1];
	hotpatch_record_t rec;
	hotpatch_reloc_t *relocs = NULL;
	uint8_t *bytes = NULL;
	size_t rsz = 0;
	hotpatch_desc_t d;
	hotpatch_hdl_t hdl;
	int good_v, good_b, plat, byte, addend, ext = 0, anchor = 0;
	int missing, extra, required, wide = 0, noplat, noqual, required_ok;
	boolean_t have_ext = B_FALSE, have_anchor = B_FALSE;
	boolean_t have_wide = B_FALSE;

	d = hpk_value_desc;
	d.hpd_funcs = plain_funcs;
	d.hpd_platform = utsname.version;
	d.hpd_records = vrec;
	d.hpd_nrecords = 1;
	if ((good_v = hotpatch_register(&d, &hdl)) == 0) {
		good_v = (hptgt_rec_plain() == 2) ? 0 : -1;
		(void) hpk_release(hdl);
	}

	d.hpd_platform = "joyent_19700101T000000Z";
	plat = hpk_reg_err(&d);
	d.hpd_platform = utsname.version;

	/* A changed byte: the last one, which no relocation covers. */
	bytes = kmem_alloc(vrec->hrc_size, KM_SLEEP);
	bcopy(vrec->hrc_bytes, bytes, vrec->hrc_size);
	bytes[vrec->hrc_size - 1] ^= 0xff;
	rec = *vrec;
	rec.hrc_bytes = bytes;
	d.hpd_records = &rec;
	byte = hpk_reg_err(&d);

	/* Records that don't match the functions. */
	d.hpd_records = brec;
	missing = hpk_reg_err(&d);
	d.hpd_records = hpk_records;
	d.hpd_nrecords = ARRAY_SIZE(hpk_records);
	extra = hpk_reg_err(&d);

	d = hpk_value_desc;
	d.hpd_funcs = reloc_funcs;
	d.hpd_platform = utsname.version;
	d.hpd_records = brec;
	d.hpd_nrecords = 1;
	if ((good_b = hotpatch_register(&d, &hdl)) == 0) {
		good_b = (hptgt_rec_reloc() == 2) ? 0 : -1;
		(void) hpk_release(hdl);
	}

	/* Each kind of relocation entry, changed. */
	rsz = brec->hrc_nrelocs * sizeof (hotpatch_reloc_t);
	relocs = kmem_alloc(rsz, KM_SLEEP);
	rec = *brec;
	rec.hrc_relocs = relocs;
	d.hpd_records = &rec;

	bcopy(brec->hrc_relocs, relocs, rsz);
	relocs[0].hpr_addend++;
	addend = hpk_reg_err(&d);

	/* Off by 2^32: the field's bytes match, but krtld would refuse it. */
	bcopy(brec->hrc_relocs, relocs, rsz);
	for (uint_t i = 0; i < brec->hrc_nrelocs; i++) {
		if (relocs[i].hpr_type == R_AMD64_PC32) {
			relocs[i].hpr_addend += 1LL << 32;
			wide = hpk_reg_err(&d);
			have_wide = B_TRUE;
			break;
		}
	}

	for (uint_t i = 0; i < brec->hrc_nrelocs; i++) {
		const hotpatch_reloc_t *r = &brec->hrc_relocs[i];

		bcopy(brec->hrc_relocs, relocs, rsz);
		if (!have_ext && (r->hpr_flags & HOTPATCH_RF_EXTERN) != 0) {
			relocs[i].hpr_sym = "membar_producer";
			ext = hpk_reg_err(&d);
			have_ext = B_TRUE;
		} else if (!have_anchor && r->hpr_sym[0] != '\0' &&
		    (r->hpr_flags & HOTPATCH_RF_EXTERN) == 0 &&
		    r->hpr_type < HOTPATCH_X_SDT) {
			relocs[i].hpr_delta += 8;
			anchor = hpk_reg_err(&d);
			have_anchor = B_TRUE;
		}
	}

	d = hpk_value_desc;
	d.hpd_funcs = plain_funcs;
	hotpatch_inject_patch = d.hpd_name;
	hotpatch_inject = HP_INJ_REQUIRE;
	required = hpk_reg_err(&d);
	d.hpd_records = vrec;
	d.hpd_nrecords = 1;
	noplat = hpk_reg_err(&d);
	d.hpd_platform = utsname.version;
	noqual = hpk_reg_err(&d);
	d.hpd_quals = hpk_live_qual();
	d.hpd_nquals = 1;
	required_ok = hpk_reg_err(&d);
	hotpatch_inject = 0;
	hotpatch_inject_patch = NULL;

	kmem_free(bytes, vrec->hrc_size);
	kmem_free(relocs, rsz);

	KT_ASSERT0(good_v, ctx);
	KT_ASSERT0(good_b, ctx);
	KT_ASSERT3S(plat, ==, ENOTSUP, ctx);
	KT_ASSERT3S(byte, ==, ENOTSUP, ctx);
	KT_ASSERT3S(missing, ==, EINVAL, ctx);
	KT_ASSERT3S(extra, ==, EINVAL, ctx);
	KT_ASSERT3S(addend, ==, ENOTSUP, ctx);
	KT_ASSERT(have_ext, ctx);
	KT_ASSERT3S(ext, ==, ENOTSUP, ctx);
	KT_ASSERT(have_anchor, ctx);
	KT_ASSERT3S(anchor, ==, ENOTSUP, ctx);
	KT_ASSERT(have_wide, ctx);
	KT_ASSERT3S(wide, ==, EINVAL, ctx);
	KT_ASSERT3S(required, ==, ENOTSUP, ctx);
	KT_ASSERT3S(noplat, ==, ENOTSUP, ctx);
	KT_ASSERT3S(noqual, ==, ENOTSUP, ctx);
	KT_ASSERT0(required_ok, ctx);
	KT_ASSERT3S(hptgt_rec_plain(), ==, 1, ctx);
	KT_ASSERT3S(hptgt_rec_reloc(), ==, 1, ctx);
	KT_PASS(ctx);
}
