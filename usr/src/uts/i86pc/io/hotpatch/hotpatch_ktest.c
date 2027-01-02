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
 * ktest suite for hotpatch. The targets are in hotpatch_ktest_tgt, apart
 * from one genunix function whose replacement behaves the same. This file
 * has what the tests share and registers them.
 */

#include <sys/types.h>
#include <sys/modctl.h>
#include <sys/thread.h>
#include <sys/sunddi.h>
#include <sys/cpuvar.h>
#include <sys/ktest.h>
#include <sys/hotpatch.h>

#include "hotpatch_impl.h"
#include "hotpatch_ktest.h"

volatile uint_t hpk_ffs_calls;

int
hpk_value(void)
{
	return (2);
}

int
hpk_static_value(void)
{
	return (4);
}

int
hpk_block(void)
{
	return (2);
}

int
hpk_ffs(long mask)
{
	atomic_inc_uint(&hpk_ffs_calls);
	return (__builtin_ffsl(mask));
}

/*
 * Replacements that exit by a jump rather than a return: one jumps to another
 * function, the other through a register.
 */
__asm__(
	"\t.text\n"
	"\t.globl\thpk_jump_out\n"
	"\t.type\thpk_jump_out, @function\n"
	"hpk_jump_out:\n"
	"\tjmp\thpk_value\n"
	"\t.size\thpk_jump_out, .-hpk_jump_out\n"
	"\t.globl\thpk_jump_reg\n"
	"\t.type\thpk_jump_reg, @function\n"
	"hpk_jump_reg:\n"
	"\tjmp\t*%rax\n"
	"\t.size\thpk_jump_reg, .-hpk_jump_reg\n");

const hotpatch_func_t hpk_value_funcs[] = {
	{ HPK_TGT, "hptgt_value", 0, (hotpatch_funcptr_t)hpk_value }
};

hotpatch_desc_t hpk_value_desc = {
	.hpd_version = HOTPATCH_VERSION,
	.hpd_name = "hpk_value",
	.hpd_modlinkage = &hpk_modlinkage,
	.hpd_funcs = hpk_value_funcs,
	.hpd_nfuncs = 1
};

void
hpk_block_thread(void *arg __unused)
{
	(void) hptgt_block();
	thread_exit();
}

/*
 * Whether fn starts with the jmp (opcode 0xe9) that hotpatch writes. Tests
 * check this before calling a target that blocks unless it is redirected.
 */
boolean_t
hpk_redirected(int (*fn)(void))
{
	return (*(const uint8_t *)(uintptr_t)fn == 0xe9);
}

int
hpk_try(const char *module, const char *name, uint_t sympos, int (*new)(void))
{
	const hotpatch_func_t funcs[] = {
		{ module, name, sympos, (hotpatch_funcptr_t)new }
	};
	hotpatch_desc_t desc = {
		.hpd_version = HOTPATCH_VERSION,
		.hpd_name = "hpk_try",
		.hpd_modlinkage = &hpk_modlinkage,
		.hpd_funcs = funcs,
		.hpd_nfuncs = 1
	};
	hotpatch_hdl_t hdl;
	int err;

	if ((err = hotpatch_register(&desc, &hdl)) == 0) {
		(void) hpk_release(hdl);
	}
	return (err);
}

/*
 * Disable and unregister a patch, waiting out a drain that a busy CPU held
 * off, so that one test doesn't leave a patch behind for the next.
 */
int
hpk_release(hotpatch_hdl_t hdl)
{
	int err = 0;

	for (uint_t i = 0; i < 50; i++) {
		if ((err = hotpatch_disable(hdl)) == 0 &&
		    (err = hotpatch_unregister(hdl)) == 0) {
			return (0);
		}
		delay(drv_usectohz(100000));
	}
	return (err);
}

/*
 * Register desc, undoing it if it unexpectedly succeeds, and return the error.
 */
int
hpk_reg_err(const hotpatch_desc_t *desc)
{
	hotpatch_hdl_t hdl;
	int err;

	if ((err = hotpatch_register(desc, &hdl)) == 0) {
		(void) hpk_release(hdl);
	}
	return (err);
}

static struct modlmisc hpk_modlmisc = {
	.misc_modops = &mod_miscops,
	.misc_linkinfo = "hotpatch ktest module"
};

struct modlinkage hpk_modlinkage = {
	.ml_rev = MODREV_1,
	.ml_linkage = { &hpk_modlmisc, NULL }
};

int
_init(void)
{
	ktest_module_hdl_t *km;
	ktest_suite_hdl_t *ks;
	int err;

	VERIFY0(ktest_create_module("hotpatch", &km));
	VERIFY0(ktest_add_suite(km, "hotpatch", &ks));
	VERIFY0(ktest_add_test(ks, "redirect", hpk_redirect_test,
	    KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "static", hpk_static_test,
	    KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "busy", hpk_busy_test, KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "active", hpk_active_test,
	    KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "quiesce", hpk_quiesce_test,
	    KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "stress", hpk_stress_test,
	    KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "genunix", hpk_genunix_test,
	    KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "offline", hpk_offline_test,
	    KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "reject", hpk_reject_test,
	    KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "abi", hpk_abi_test, KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "eligible", hpk_eligible_test,
	    KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "inject", hpk_inject_test,
	    KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "reserve", hpk_reserve_test,
	    KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "verify", hpk_verify_test,
	    KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "qualify", hpk_qualify_test,
	    KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "fbt", hpk_fbt_test, KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "modes", hpk_modes_test, KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "callbacks", hpk_callbacks_test,
	    KTEST_FLAG_NONE));
	VERIFY0(ktest_add_test(ks, "report", hpk_report_test,
	    KTEST_FLAG_NONE));

	if ((err = ktest_register_module(km)) != 0) {
		ktest_free_module(km);
		return (err);
	}

	if ((err = mod_install(&hpk_modlinkage)) != 0) {
		ktest_unregister_module("hotpatch");
		return (err);
	}

	return (0);
}

int
_fini(void)
{
	int err;

	if ((err = mod_remove(&hpk_modlinkage)) != 0)
		return (err);

	ktest_unregister_module("hotpatch");
	return (0);
}

int
_info(struct modinfo *modinfop)
{
	return (mod_info(&hpk_modlinkage, modinfop));
}
