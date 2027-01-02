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
 * A minimal patch module for the hotpatchadm(8) test. Loading it redirects
 * hptgt_value() in hotpatch_ktest_tgt; the module can be unloaded once the
 * patch has been disabled. It carries no records, platform or qualification,
 * so it only loads while hotpatch_require_records is clear.
 */

#include <sys/types.h>
#include <sys/modctl.h>
#include <sys/hotpatch.h>

static struct modlmisc hps_modlmisc = {
	.misc_modops = &mod_miscops,
	.misc_linkinfo = "hotpatch sample"
};

static struct modlinkage hps_modlinkage = {
	.ml_rev = MODREV_1,
	.ml_linkage = { &hps_modlmisc, NULL }
};

static int
hps_value(void)
{
	return (5);
}

static const hotpatch_func_t hps_funcs[] = {
	{ "misc/ktest/hotpatch_ktest_tgt", "hptgt_value", 0,
	    (hotpatch_funcptr_t)hps_value }
};

static const hotpatch_desc_t hps_desc = {
	.hpd_version = HOTPATCH_VERSION,
	.hpd_name = "hotpatch_sample",
	.hpd_modlinkage = &hps_modlinkage,
	.hpd_funcs = hps_funcs,
	.hpd_nfuncs = 1
};

static hotpatch_hdl_t hps_hdl;

int
_init(void)
{
	int err;

	if ((err = mod_install(&hps_modlinkage)) != 0)
		return (err);

	if ((err = hotpatch_register(&hps_desc, &hps_hdl)) != 0)
		(void) mod_remove(&hps_modlinkage);
	return (err);
}

int
_fini(void)
{
	int err;

	if ((err = hotpatch_unregister(hps_hdl)) != 0)
		return (err);
	return (mod_remove(&hps_modlinkage));
}

int
_info(struct modinfo *modinfop)
{
	return (mod_info(&hps_modlinkage, modinfop));
}
