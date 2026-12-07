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
 * The /dev/hotpatch control device: list, enable, disable and settle
 * registered patches, list their functions, and tag them with what the patch
 * client installed. The registry itself is in hotpatch.c.
 */

#include <sys/types.h>
#include <sys/errno.h>
#include <sys/conf.h>
#include <sys/modctl.h>
#include <sys/kmem.h>
#include <sys/ddi.h>
#include <sys/sunddi.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/cred.h>
#include <sys/policy.h>
#include <sys/zone.h>
#include <sys/sysmacros.h>
#include <sys/debug.h>
#include <sys/archsystm.h>
#include <sys/hotpatch.h>

#include "hotpatch_impl.h"

static dev_info_t *hotpatch_dip;

/*
 * The ioctl structures are the same for 32-bit and 64-bit callers: every
 * member has a fixed width, and none is followed by padding.
 */
CTASSERT(sizeof (hotpatch_info_t) == 432);
CTASSERT(sizeof (hotpatch_list_t) == 16);
CTASSERT(sizeof (hotpatch_name_t) == 72);
CTASSERT(sizeof (hotpatch_finfo_t) == 1168);
CTASSERT(sizeof (hotpatch_funcs_t) == 512);
CTASSERT(sizeof (hotpatch_tag_t) == 192);

/* hpi_module holds a module name. */
CTASSERT(MODMAXNAMELEN <= HOTPATCH_NAMELEN);

static void
hotpatch_fill_info(const hotpatch_t *hp, hotpatch_info_t *hpi)
{
	ASSERT(MUTEX_HELD(&hotpatch_lock));

	bzero(hpi, sizeof (*hpi));
	(void) strlcpy(hpi->hpi_name, hp->hp_name, sizeof (hpi->hpi_name));
	(void) strlcpy(hpi->hpi_module, hp->hp_ctl->mod_modname,
	    sizeof (hpi->hpi_module));
	hpi->hpi_modid = hp->hp_ctl->mod_id;
	hpi->hpi_nfuncs = hp->hp_nsites;
	hpi->hpi_reports = hp->hp_reports;
	hpi->hpi_last_report = (hp->hp_report_last == 0) ? 0 :
	    gethrestime_sec() - (gethrtime() - hp->hp_report_last) / NANOSEC;
	hpi->hpi_state = hp->hp_enabled ? HOTPATCH_STATE_ENABLED :
	    hp->hp_draining ? HOTPATCH_STATE_DRAINING :
	    HOTPATCH_STATE_DISABLED;
	if (hp->hp_enabled && hp->hp_settled)
		hpi->hpi_flags |= HOTPATCH_INFO_SETTLED;
	if ((hp->hp_flags & HP_ENTRY) != 0)
		hpi->hpi_flags |= HOTPATCH_INFO_ENTRY;
	if ((hp->hp_flags & HP_NO_REVERT) != 0)
		hpi->hpi_flags |= HOTPATCH_INFO_NO_REVERT;
	if (hp->hp_verified)
		hpi->hpi_flags |= HOTPATCH_INFO_VERIFIED;
	if (hp->hp_nquals != 0)
		hpi->hpi_flags |= HOTPATCH_INFO_QUALIFIED;
	hpi->hpi_pause_last = hp->hp_stats.hpst_pause;
	hpi->hpi_pause_max = hp->hp_stats.hpst_pause_max;
	(void) strlcpy(hpi->hpi_platform, hp->hp_platform,
	    sizeof (hpi->hpi_platform));
	if (hp->hp_qmatch != 0) {
		(void) strlcpy(hpi->hpi_qual,
		    hp->hp_quals[hp->hp_qmatch - 1].hqs_id,
		    sizeof (hpi->hpi_qual));
	}
	(void) strlcpy(hpi->hpi_tag, hp->hp_tag, sizeof (hpi->hpi_tag));
}

static uint32_t
hotpatch_count(void)
{
	uint32_t n = 0;

	ASSERT(MUTEX_HELD(&hotpatch_lock));

	for (hotpatch_t *hp = list_head(&hotpatch_list); hp != NULL;
	    hp = list_next(&hotpatch_list, hp)) {
		n++;
	}
	return (n);
}

static int
hotpatch_ioc_list(intptr_t arg, int mode)
{
	hotpatch_list_t hpl;
	hotpatch_info_t *info = NULL;
	hotpatch_t *hp;
	uint32_t total, n, max = 0;
	int err = 0;

	if (ddi_copyin((void *)arg, &hpl, sizeof (hpl), mode) != 0)
		return (EFAULT);
	if (hpl.hpl_pad != 0)
		return (EINVAL);

	hotpatch_reap();

	/*
	 * The buffer is allocated without hotpatch_lock, so the list is
	 * counted again once the lock is held. The loop ends once the buffer
	 * is large enough.
	 */
	for (;;) {
		mutex_enter(&hotpatch_lock);
		total = hotpatch_count();
		n = MIN(hpl.hpl_count, total);
		if (n <= max)
			break;
		mutex_exit(&hotpatch_lock);

		if (info != NULL)
			kmem_free(info, max * sizeof (*info));
		max = n;
		info = kmem_alloc(max * sizeof (*info), KM_SLEEP);
	}
	hp = list_head(&hotpatch_list);
	for (uint32_t i = 0; i < n; i++) {
		hotpatch_fill_info(hp, &info[i]);
		hp = list_next(&hotpatch_list, hp);
	}
	mutex_exit(&hotpatch_lock);

	if (n != 0 && ddi_copyout(info, (void *)(uintptr_t)hpl.hpl_info,
	    n * sizeof (*info), mode) != 0) {
		err = EFAULT;
	}
	hpl.hpl_count = total;
	if (err == 0 && ddi_copyout(&hpl, (void *)arg, sizeof (hpl), mode) != 0)
		err = EFAULT;

	if (info != NULL)
		kmem_free(info, max * sizeof (*info));
	return (err);
}

static int
hotpatch_ioc_funcs(intptr_t arg, int mode)
{
	hotpatch_funcs_t hfl;
	hotpatch_finfo_t *fi = NULL;
	hotpatch_t *hp;
	uint32_t total, n, max;
	int err = 0;

	if (ddi_copyin((void *)arg, &hfl, sizeof (hfl), mode) != 0)
		return (EFAULT);
	if (strnlen(hfl.hfl_patch, sizeof (hfl.hfl_patch)) ==
	    sizeof (hfl.hfl_patch) || hfl.hfl_pad != 0) {
		return (EINVAL);
	}

	/* No patch has more functions than this. */
	max = MIN(hfl.hfl_count, HOTPATCH_MAX_FUNCS);
	if (max != 0)
		fi = kmem_zalloc(max * sizeof (*fi), KM_SLEEP);

	mutex_enter(&hotpatch_lock);
	if ((hp = hotpatch_lookup(hfl.hfl_patch)) == NULL) {
		mutex_exit(&hotpatch_lock);
		err = ENOENT;
		goto out;
	}
	hotpatch_fill_info(hp, &hfl.hfl_hpi);
	total = hp->hp_nsites;
	n = MIN(max, total);
	for (uint32_t i = 0; i < n; i++) {
		const hotpatch_site_t *hs = &hp->hp_sites[i];

		(void) strlcpy(fi[i].hfi_module, hs->hs_module,
		    sizeof (fi[i].hfi_module));
		(void) strlcpy(fi[i].hfi_name, hs->hs_name,
		    sizeof (fi[i].hfi_name));
		fi[i].hfi_sympos = hs->hs_sympos;
		if ((hs->hs_flags & HOTPATCH_F_ENTRY) != 0)
			fi[i].hfi_flags |= HOTPATCH_FI_ENTRY;
		fi[i].hfi_size = hs->hs_oldsize;
		if (hs->hs_why != NULL) {
			(void) strlcpy(fi[i].hfi_why, hs->hs_why,
			    sizeof (fi[i].hfi_why));
		}
	}
	mutex_exit(&hotpatch_lock);

	if (n != 0 && ddi_copyout(fi, (void *)(uintptr_t)hfl.hfl_info,
	    n * sizeof (*fi), mode) != 0) {
		err = EFAULT;
	}
	hfl.hfl_count = total;
	if (err == 0 && ddi_copyout(&hfl, (void *)arg, sizeof (hfl), mode) != 0)
		err = EFAULT;
out:
	if (fi != NULL)
		kmem_free(fi, max * sizeof (*fi));
	return (err);
}

static int
hotpatch_ioc_tag(intptr_t arg, int mode)
{
	hotpatch_tag_t htg;
	hotpatch_t *hp;
	size_t len;

	if ((mode & FWRITE) == 0)
		return (EBADF);
	if (ddi_copyin((void *)arg, &htg, sizeof (htg), mode) != 0)
		return (EFAULT);
	if (strnlen(htg.htg_name, sizeof (htg.htg_name)) ==
	    sizeof (htg.htg_name) ||
	    (len = strnlen(htg.htg_tag, sizeof (htg.htg_tag))) ==
	    sizeof (htg.htg_tag)) {
		return (EINVAL);
	}
	for (size_t i = 0; i < len; i++) {
		if (htg.htg_tag[i] < 0x20 || htg.htg_tag[i] > 0x7e)
			return (EINVAL);
	}

	mutex_enter(&hotpatch_lock);
	if ((hp = hotpatch_lookup(htg.htg_name)) != NULL)
		(void) strlcpy(hp->hp_tag, htg.htg_tag, sizeof (hp->hp_tag));
	mutex_exit(&hotpatch_lock);
	return (hp == NULL ? ENOENT : 0);
}

static int
hotpatch_ioc_settle(intptr_t arg, int mode)
{
	hotpatch_name_t hpn;

	if ((mode & FWRITE) == 0)
		return (EBADF);
	if (ddi_copyin((void *)arg, &hpn, sizeof (hpn), mode) != 0)
		return (EFAULT);
	if (strnlen(hpn.hpn_name, sizeof (hpn.hpn_name)) ==
	    sizeof (hpn.hpn_name) || hpn.hpn_flags != 0 || hpn.hpn_pad != 0) {
		return (EINVAL);
	}
	return (hotpatch_settle_name(hpn.hpn_name));
}

static int
hotpatch_ioc_set(intptr_t arg, int mode, boolean_t enable)
{
	uintptr_t stkfloor = (uintptr_t)getfp();
	hotpatch_name_t hpn;
	int err;

	if ((mode & FWRITE) == 0)
		return (EBADF);
	if (ddi_copyin((void *)arg, &hpn, sizeof (hpn), mode) != 0)
		return (EFAULT);
	if (strnlen(hpn.hpn_name, sizeof (hpn.hpn_name)) ==
	    sizeof (hpn.hpn_name) ||
	    (hpn.hpn_flags & ~HOTPATCH_SET_FORCE) != 0 || hpn.hpn_pad != 0) {
		return (EINVAL);
	}
	if (enable && (err = hotpatch_fbt_ensure()) != 0)
		return (err);

	return (hotpatch_set(NULL, hpn.hpn_name, enable, stkfloor,
	    (hpn.hpn_flags & HOTPATCH_SET_FORCE) == 0));
}

static int
hotpatch_priv(cred_t *cr)
{
	if (crgetzoneid(cr) != GLOBAL_ZONEID)
		return (EPERM);
	return (secpolicy_sys_config(cr, B_FALSE));
}

static int
hotpatch_open(dev_t *devp, int flag __unused, int otyp, cred_t *cr)
{
	if (otyp != OTYP_CHR || getminor(*devp) != 0)
		return (ENXIO);
	return (hotpatch_priv(cr));
}

static int
hotpatch_close(dev_t dev __unused, int flag __unused, int otyp __unused,
    cred_t *cr __unused)
{
	return (0);
}

static int
hotpatch_ioctl(dev_t dev __unused, int cmd, intptr_t arg, int mode,
    cred_t *cr, int *rvalp __unused)
{
	int err;

	if ((err = hotpatch_priv(cr)) != 0)
		return (err);

	switch (cmd) {
	case HOTPATCH_IOC_LIST:
		return (hotpatch_ioc_list(arg, mode));
	case HOTPATCH_IOC_ENABLE:
		return (hotpatch_ioc_set(arg, mode, B_TRUE));
	case HOTPATCH_IOC_DISABLE:
		return (hotpatch_ioc_set(arg, mode, B_FALSE));
	case HOTPATCH_IOC_FUNCS:
		return (hotpatch_ioc_funcs(arg, mode));
	case HOTPATCH_IOC_SETTLE:
		return (hotpatch_ioc_settle(arg, mode));
	case HOTPATCH_IOC_TAG:
		return (hotpatch_ioc_tag(arg, mode));
	default:
		return (ENOTTY);
	}
}

static int
hotpatch_attach(dev_info_t *dip, ddi_attach_cmd_t cmd)
{
	if (cmd != DDI_ATTACH)
		return (DDI_FAILURE);
	if (ddi_get_instance(dip) != 0 || hotpatch_dip != NULL)
		return (DDI_FAILURE);

	if (ddi_create_minor_node(dip, "hotpatch", S_IFCHR, 0, DDI_PSEUDO,
	    0) != DDI_SUCCESS) {
		return (DDI_FAILURE);
	}

	hotpatch_dip = dip;
	ddi_report_dev(dip);
	return (DDI_SUCCESS);
}

static int
hotpatch_detach(dev_info_t *dip, ddi_detach_cmd_t cmd)
{
	if (cmd != DDI_DETACH)
		return (DDI_FAILURE);

	ddi_remove_minor_node(dip, NULL);
	hotpatch_dip = NULL;
	return (DDI_SUCCESS);
}

static int
hotpatch_getinfo(dev_info_t *dip __unused, ddi_info_cmd_t cmd, void *arg,
    void **resultp)
{
	switch (cmd) {
	case DDI_INFO_DEVT2DEVINFO:
		if (hotpatch_dip == NULL)
			return (DDI_FAILURE);
		*resultp = hotpatch_dip;
		return (DDI_SUCCESS);
	case DDI_INFO_DEVT2INSTANCE:
		*resultp = (void *)(uintptr_t)getminor((dev_t)arg);
		return (DDI_SUCCESS);
	default:
		return (DDI_FAILURE);
	}
}

static struct cb_ops hotpatch_cb_ops = {
	.cb_open = hotpatch_open,
	.cb_close = hotpatch_close,
	.cb_strategy = nodev,
	.cb_print = nodev,
	.cb_dump = nodev,
	.cb_read = nodev,
	.cb_write = nodev,
	.cb_ioctl = hotpatch_ioctl,
	.cb_devmap = nodev,
	.cb_mmap = nodev,
	.cb_segmap = nodev,
	.cb_chpoll = nochpoll,
	.cb_prop_op = ddi_prop_op,
	.cb_str = NULL,
	.cb_flag = D_MP | D_64BIT,
	.cb_rev = CB_REV,
	.cb_aread = nodev,
	.cb_awrite = nodev
};

static struct dev_ops hotpatch_dev_ops = {
	.devo_rev = DEVO_REV,
	.devo_refcnt = 0,
	.devo_getinfo = hotpatch_getinfo,
	.devo_identify = nulldev,
	.devo_probe = nulldev,
	.devo_attach = hotpatch_attach,
	.devo_detach = hotpatch_detach,
	.devo_reset = nodev,
	.devo_cb_ops = &hotpatch_cb_ops,
	.devo_bus_ops = NULL,
	.devo_power = NULL,
	.devo_quiesce = ddi_quiesce_not_needed
};

static struct modldrv hotpatch_modldrv = {
	.drv_modops = &mod_driverops,
	.drv_linkinfo = "kernel hot patching",
	.drv_dev_ops = &hotpatch_dev_ops
};

static struct modlinkage hotpatch_modlinkage = {
	.ml_rev = MODREV_1,
	.ml_linkage = { &hotpatch_modldrv, NULL }
};

int
_init(void)
{
	int err;

	hotpatch_registry_init();
	if ((err = mod_install(&hotpatch_modlinkage)) != 0)
		hotpatch_registry_destroy();
	return (err);
}

int
_fini(void)
{
	int err;

	if ((err = hotpatch_registry_fini()) != 0)
		return (err);
	if ((err = mod_remove(&hotpatch_modlinkage)) != 0)
		return (err);

	hotpatch_registry_destroy();
	return (0);
}

int
_info(struct modinfo *modinfop)
{
	return (mod_info(&hotpatch_modlinkage, modinfop));
}
