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
 * Kernel hot patching.
 *
 * A hot patch module calls hotpatch_register() from _init with a list of
 * target functions and their replacements. Each target's first instruction
 * bytes are replaced with a jmp to the replacement, so calls to the target,
 * including calls through function pointers, run the new code. The old code
 * stays in place and is restored by hotpatch_disable(). Whole functions are
 * replaced; a patch can't change data structure layouts or code that has been
 * inlined into callers.
 *
 * Every module a patch refers to is held with ddi_modopen() for as long as the
 * patch is registered. While a patch is enabled or draining, its own module
 * counts as having an enabled probe (mod_nenabled), which modunload refuses to
 * remove, so no jmp or running thread can point at unloaded code.
 *
 * Files
 *
 *	hotpatch.c		the registry of patches and their states
 *	hotpatch_resolve.c	finding and checking what a descriptor names
 *	hotpatch_verify.c	comparing targets with verification records
 *	hotpatch_qual.c		matching the machine with qualification profiles
 *	hotpatch_x86.c		the idle check and the text write
 *	hotpatch_report.c	reports from replacement code
 *	hotpatch_dev.c		the /dev/hotpatch device
 *
 * States
 *
 * A registered patch is enabled, draining or disabled (hp_enabled and
 * hp_draining). Registering a patch enables it, and only a disabled patch
 * can be unregistered.
 *
 *	             disable                 no thread is left
 *	             (ENTRY functions)       in the patch module
 *	ENABLED ------------------> DRAINING ------------------> DISABLED
 *	   |                                                        ^  |
 *	   |         disable (IDLE functions only)                  |  |
 *	   +--------------------------------------------------------+  |
 *	   ^                                                           |
 *	   |         enable                                            |
 *	   +-----------------------------------------------------------+
 *
 * Disabling a patch that has only HOTPATCH_F_IDLE functions checks the whole
 * patch module, so the patch is disabled at once. One with HOTPATCH_F_ENTRY
 * functions restores the text while threads may still be in its replacement
 * code, so it drains, and each later disable checks the module again. While
 * such a patch is enabled it is also settled or not (hp_settled): settled
 * once no thread is left in the old code of its ENTRY functions.
 *
 * Locking
 *
 * hotpatch_lock protects the list of patches, the state of each one
 * (hp_enabled, hp_draining, hp_settled, hp_qmatch, hp_tag, hp_stats and what
 * has been logged), and the operation reservation.
 *
 * Switching a patch waits, calls into the patch module and pauses CPUs, none
 * of which can be done under a mutex that readers of the list need. One
 * thread at a time holds the reservation instead (hotpatch_op_owner), taken
 * and dropped under hotpatch_lock. Only its holder changes the state of the
 * patch it names (hotpatch_op_hp), and that patch can't be unregistered or
 * reaped meanwhile.
 *
 * hotpatch_fbt_lock serializes hotpatch_fbt_ensure() and is held while fbt
 * is loaded. hotpatch_report_lock protects the logging thread's flags.
 *
 * Lock order:
 *
 *	hotpatch_fbt_lock -> the locks ddi_modopen() takes
 *	cpu_lock -> mod_lock
 *
 * hotpatch_lock and hotpatch_report_lock are leaves: nothing else is taken
 * while either is held, and neither is held with cpu_lock. No lock is taken
 * once pause_cpus() has returned, since its holder may be paused.
 */

#include <sys/types.h>
#include <sys/errno.h>
#include <sys/modctl.h>
#include <sys/cpuvar.h>
#include <sys/kobj.h>
#include <sys/kmem.h>
#include <sys/ddi.h>
#include <sys/sunddi.h>
#include <sys/stat.h>
#include <sys/cmn_err.h>
#include <sys/debug.h>
#include <sys/archsystm.h>
#include <sys/stddef.h>
#include <sys/hotpatch.h>

#include "hotpatch_impl.h"

/*
 * Attempts to enable or disable a patch before giving up, and the delay
 * between them.
 */
uint_t hotpatch_retries = 10;
clock_t hotpatch_retry_delay_us = 100000;
volatile hotpatch_inject_t hotpatch_inject;
const char *volatile hotpatch_inject_patch;

uint_t
hotpatch_injected(const hotpatch_t *hp, uint_t which)
{
	const char *name = hotpatch_inject_patch;

	if ((hotpatch_inject & which) == 0 || name == NULL ||
	    strcmp(hp->hp_name, name) != 0) {
		return (0);
	}
	return (hotpatch_inject & which);
}

kmutex_t hotpatch_lock;
list_t hotpatch_list;

/* The operation reservation, under hotpatch_lock; see hotpatch_set_op(). */
kthread_t *hotpatch_op_owner;
hotpatch_t *hotpatch_op_hp;

/*
 * An fbt that rewrites a probe byte without checking its current value could
 * put an int3 into a patch's jmp, so no patch is enabled until the running
 * fbt is known to check the byte first. hotpatch_fbt_lock serializes the
 * check.
 * hotpatch_fbt_fixed is set once, under the lock, and stays set until the
 * driver unloads, so it is read without the lock: a stale read can only
 * refuse an enable.
 */
static kmutex_t hotpatch_fbt_lock;
static volatile boolean_t hotpatch_fbt_fixed;
static ddi_modhandle_t hotpatch_fbt_modh;

/* Native fbt's provide function, set with hotpatch_fbt_fixed. */
static hotpatch_span_t hotpatch_fbt_native;

/* The instruction decoder fbt uses, in unix. */
static hotpatch_span_t hotpatch_instr_size;

static void
hotpatch_free(hotpatch_t *hp)
{
	if (hp->hp_sites != NULL) {
		for (uint_t i = 0; i < hp->hp_nsites; i++) {
			hotpatch_site_t *hs = &hp->hp_sites[i];

			hotpatch_mod_close(hs->hs_modh);
			if (hs->hs_why != NULL)
				kmem_free(hs->hs_why, hs->hs_whysize);
		}
		kmem_free(hp->hp_sites,
		    hp->hp_nsites * sizeof (*hp->hp_sites));
	}
	if (hp->hp_symmods != NULL) {
		for (uint_t i = 0; i < hp->hp_nsymmods; i++)
			hotpatch_mod_close(hp->hp_symmods[i]);
		kmem_free(hp->hp_symmods,
		    hp->hp_nsymmods * sizeof (*hp->hp_symmods));
	}
	if (hp->hp_quiesce != NULL) {
		for (uint_t i = 0; i < hp->hp_nquiesce; i++)
			hotpatch_mod_close(hp->hp_quiesce[i].hq_modh);
		kmem_free(hp->hp_quiesce,
		    hp->hp_nquiesce * sizeof (*hp->hp_quiesce));
	}
	hotpatch_qual_free(hp);
	hotpatch_report_free(hp);
	kmem_free(hp, sizeof (*hp));
}

hotpatch_t *
hotpatch_lookup(const char *name)
{
	ASSERT(MUTEX_HELD(&hotpatch_lock));

	for (hotpatch_t *hp = list_head(&hotpatch_list); hp != NULL;
	    hp = list_next(&hotpatch_list, hp)) {
		if (strcmp(hp->hp_name, name) == 0)
			return (hp);
	}
	return (NULL);
}

/*
 * Two patches can't cover overlapping bytes, whatever state either is in:
 * neither's checks cover threads in the other's replacement, and restoring
 * one would undo the other.
 */
static boolean_t
hotpatch_conflicts(const hotpatch_t *hp)
{
	ASSERT(MUTEX_HELD(&hotpatch_lock));

	for (hotpatch_t *o = list_head(&hotpatch_list); o != NULL;
	    o = list_next(&hotpatch_list, o)) {
		if (o == hp)
			continue;
		for (uint_t i = 0; i < hp->hp_nsites; i++) {
			for (uint_t j = 0; j < o->hp_nsites; j++) {
				if (hotpatch_windows_overlap(&hp->hp_sites[i],
				    &o->hp_sites[j])) {
					return (B_TRUE);
				}
			}
		}
	}
	return (B_FALSE);
}

/*
 * mod_nenabled is shared with DTrace, which also updates it under cpu_lock.
 */
static boolean_t
hotpatch_owner_loaded(const hotpatch_t *hp)
{
	return (hp->hp_ctl->mod_loaded != 0 &&
	    hp->hp_ctl->mod_loadcnt == hp->hp_loadcnt);
}

static void
hotpatch_owner_rele(hotpatch_t *hp)
{
	mutex_enter(&cpu_lock);
	ASSERT3S(hp->hp_ctl->mod_nenabled, >, 0);
	hp->hp_ctl->mod_nenabled--;
	mutex_exit(&cpu_lock);
}

/*
 * The hold is taken first: an unload that starts after it sees
 * mod_nenabled and refuses. One already under way, or a load, has the module
 * busy, unless it is this thread's own load of the patch module.
 */
static boolean_t
hotpatch_owner_hold(hotpatch_t *hp)
{
	struct modctl *ctl = hp->hp_ctl;
	boolean_t ok;

	mutex_enter(&cpu_lock);
	ctl->mod_nenabled++;
	mutex_exit(&cpu_lock);

	mutex_enter(&mod_lock);
	ok = (ctl->mod_busy == 0 || ctl->mod_inprogress_thread == curthread) &&
	    hotpatch_owner_loaded(hp);
	mutex_exit(&mod_lock);

	if (!ok)
		hotpatch_owner_rele(hp);
	return (ok);
}

/*
 * A disabled patch doesn't hold its module, so a module that unloads without
 * unregistering leaves a patch whose code and strings are gone, or have been
 * replaced by a later load of the module. Such a patch can never be enabled
 * again; it is freed here.
 */
void
hotpatch_reap(void)
{
	list_t dead;
	hotpatch_t *hp, *next;

	list_create(&dead, sizeof (hotpatch_t), offsetof(hotpatch_t, hp_node));
	mutex_enter(&hotpatch_lock);
	for (hp = list_head(&hotpatch_list); hp != NULL; hp = next) {
		next = list_next(&hotpatch_list, hp);
		if (!hp->hp_enabled && !hp->hp_draining &&
		    hp != hotpatch_op_hp && !hotpatch_owner_loaded(hp)) {
			list_remove(&hotpatch_list, hp);
			list_insert_tail(&dead, hp);
		}
	}
	mutex_exit(&hotpatch_lock);

	while ((hp = list_remove_head(&dead)) != NULL) {
		cmn_err(CE_NOTE, "!hotpatch: %s: removed, its module %s was "
		    "unloaded without unregistering it", hp->hp_name,
		    hp->hp_ctl->mod_modname);
		hotpatch_free(hp);
	}
	list_destroy(&dead);
}

/*
 * A disable that isn't forced is refused for hotpatch_disable_holdoff seconds
 * after the patch reports.
 */
boolean_t
hotpatch_held_off(const hotpatch_t *hp)
{
	return (hp->hp_holdoff && hp->hp_report_last != 0 &&
	    gethrtime() - hp->hp_report_last <
	    (hrtime_t)hotpatch_disable_holdoff * NANOSEC);
}

static int
hotpatch_try(hotpatch_t *hp, hotpatch_op_t op, uintptr_t stkfloor)
{
	uint_t retries = hotpatch_injected(hp, HP_INJ_SWITCH) != 0 ? 0 :
	    hotpatch_retries;
	int err = 0;

	for (uint_t i = 0; i <= retries; i++) {
		if (i != 0)
			delay(drv_usectohz(hotpatch_retry_delay_us));
		err = hotpatch_arch_swap(hp, op, stkfloor);
		if (err != EBUSY && err != EAGAIN && err != ETIME)
			break;
	}
	return (err);
}

static void
hotpatch_log(const hotpatch_t *hp, boolean_t enable)
{
	cmn_err(CE_NOTE, "hotpatch: %s %s (%u functions)", hp->hp_name,
	    enable ? "enabled" : "disabled", hp->hp_nsites);
	for (uint_t i = 0; i < hp->hp_nsites; i++) {
		const hotpatch_site_t *hs = &hp->hp_sites[i];

		cmn_err(CE_CONT, "!hotpatch: %s: %s`%s %s\n", hp->hp_name,
		    hs->hs_module, hs->hs_name,
		    enable ? "redirected" : "restored");
	}
}

/*
 * Operations that change a patch's state run one at a time, under a
 * reservation taken with hotpatch_lock held. Only the holder changes
 * hp_enabled and hp_draining, and it does so with hotpatch_lock held so the
 * registry can be read at any time; it never holds hotpatch_lock while CPUs
 * are paused. The patch it is working on can't be unregistered. EAGAIN means
 * another thread holds the reservation.
 */

/* How long a registration waits for another operation, in steps of this. */
#define	HOTPATCH_OP_WAIT_US	10000
uint_t hotpatch_op_wait = 3000;

static int
hotpatch_op_begin_locked(hotpatch_t *hp)
{
	ASSERT(MUTEX_HELD(&hotpatch_lock));

	if (hotpatch_op_owner == curthread)
		return (EDEADLK);
	if (hotpatch_op_owner != NULL)
		return (EAGAIN);
	hotpatch_op_owner = curthread;
	hotpatch_op_hp = hp;
	return (0);
}

static void
hotpatch_op_end(void)
{
	mutex_enter(&hotpatch_lock);
	ASSERT3P(hotpatch_op_owner, ==, curthread);
	hotpatch_op_owner = NULL;
	hotpatch_op_hp = NULL;
	mutex_exit(&hotpatch_lock);
}

static void
hotpatch_set_state(hotpatch_t *hp, boolean_t enabled, boolean_t draining)
{
	mutex_enter(&hotpatch_lock);
	hp->hp_enabled = enabled;
	hp->hp_draining = draining;
	hp->hp_settled = B_FALSE;
	mutex_exit(&hotpatch_lock);
}

/*
 * An enabled patch is settled once no thread is left in the old body of any
 * of its ENTRY functions, and at once if it has none. Enabling makes one
 * attempt, so as not to delay; hotpatch_settle() retries.
 */
static int
hotpatch_settle_op(hotpatch_t *hp, uintptr_t stkfloor, boolean_t retry)
{
	int err = 0;

	if ((hp->hp_flags & HP_ENTRY) != 0) {
		err = retry ? hotpatch_try(hp, HOTPATCH_SETTLE, stkfloor) :
		    hotpatch_arch_swap(hp, HOTPATCH_SETTLE, stkfloor);
	}

	mutex_enter(&hotpatch_lock);
	hp->hp_settled = (err == 0);
	mutex_exit(&hotpatch_lock);
	return (err);
}

/*
 * The owner hold is taken when a patch is enabled and dropped once it is
 * disabled and no thread is left in its module. A draining patch keeps the
 * hold, and disabling it again retries the check. Called with the
 * reservation held.
 */
static int
hotpatch_set_op(hotpatch_t *hp, boolean_t enable, uintptr_t stkfloor)
{
	const hotpatch_callbacks_t *cb = &hp->hp_cb;
	boolean_t conflict;
	int err;

	ASSERT3P(hotpatch_op_owner, ==, curthread);

	if (enable) {
		if (hp->hp_enabled)
			return (0);
		/* Its old replacement code may still be running. */
		if (hp->hp_draining)
			return (EBUSY);
		if (!hotpatch_fbt_fixed) {
			cmn_err(CE_WARN, "hotpatch: %s: fbt has not been "
			    "checked", hp->hp_name);
			return (ENOTSUP);
		}
		mutex_enter(&hotpatch_lock);
		conflict = hotpatch_conflicts(hp);
		mutex_exit(&hotpatch_lock);
		if (conflict)
			return (EBUSY);
		if (!hotpatch_owner_hold(hp))
			return (ENXIO);
		if (cb->hcb_pre_enable != NULL &&
		    (err = cb->hcb_pre_enable(cb->hcb_arg)) != 0) {
			hotpatch_owner_rele(hp);
			cmn_err(CE_WARN, "hotpatch: %s: not enabled: its "
			    "pre-enable callback failed: error %d", hp->hp_name,
			    err);
			return (err);
		}
		if ((err = hotpatch_try(hp, HOTPATCH_ENABLE, stkfloor)) != 0) {
			if (cb->hcb_post_disable != NULL)
				cb->hcb_post_disable(cb->hcb_arg);
			hotpatch_owner_rele(hp);
			cmn_err(CE_WARN, "hotpatch: %s: enable failed: "
			    "error %d", hp->hp_name, err);
			return (err);
		}
		hotpatch_set_state(hp, B_TRUE, B_FALSE);
		hotpatch_log(hp, B_TRUE);
		if (cb->hcb_post_enable != NULL)
			cb->hcb_post_enable(cb->hcb_arg);
		(void) hotpatch_settle_op(hp, stkfloor, B_FALSE);
		return (0);
	}

	if (hp->hp_enabled && (hp->hp_flags & HP_NO_REVERT) != 0 &&
	    hotpatch_injected(hp, HP_INJ_REVERT) == 0) {
		return (EPERM);
	}

	if (hp->hp_enabled) {
		if (hotpatch_held_off(hp))
			return (ECANCELED);
		if (cb->hcb_pre_disable != NULL &&
		    (err = cb->hcb_pre_disable(cb->hcb_arg)) != 0) {
			return (err);
		}
		if ((err = hotpatch_try(hp, HOTPATCH_DISABLE, stkfloor)) != 0) {
			cmn_err(CE_WARN, "hotpatch: %s: disable failed: "
			    "error %d", hp->hp_name, err);
			return (err);
		}
		hotpatch_log(hp, B_FALSE);
		if ((hp->hp_flags & HP_ENTRY) == 0) {
			hotpatch_set_state(hp, B_FALSE, B_FALSE);
			if (cb->hcb_post_disable != NULL)
				cb->hcb_post_disable(cb->hcb_arg);
			if (cb->hcb_drained != NULL)
				cb->hcb_drained(cb->hcb_arg);
			hotpatch_owner_rele(hp);
			return (0);
		}

		/* The code is restored either way, so this isn't an error. */
		hotpatch_set_state(hp, B_FALSE, B_TRUE);
		if (cb->hcb_post_disable != NULL)
			cb->hcb_post_disable(cb->hcb_arg);
		if (hotpatch_try(hp, HOTPATCH_DRAIN, stkfloor) != 0)
			return (0);
	} else if (!hp->hp_draining) {
		return (0);
	} else if ((err = hotpatch_try(hp, HOTPATCH_DRAIN, stkfloor)) != 0) {
		return (err);
	}

	hotpatch_set_state(hp, B_FALSE, B_FALSE);
	if (cb->hcb_drained != NULL)
		cb->hcb_drained(cb->hcb_arg);
	hotpatch_owner_rele(hp);
	cmn_err(CE_NOTE, "!hotpatch: %s drained", hp->hp_name);
	return (0);
}

/* Take the reservation for hp, found by name when hp is NULL. */
static int
hotpatch_op_begin(hotpatch_t **hpp, const char *name)
{
	int err;

	mutex_enter(&hotpatch_lock);
	if (*hpp == NULL && (*hpp = hotpatch_lookup(name)) == NULL)
		err = ENOENT;
	else
		err = hotpatch_op_begin_locked(*hpp);
	mutex_exit(&hotpatch_lock);
	return (err);
}

/*
 * Enable or disable a patch, by handle or by name. A disable with holdoff set
 * is refused for a while after the patch has reported.
 */
int
hotpatch_set(hotpatch_t *hp, const char *name, boolean_t enable,
    uintptr_t stkfloor, boolean_t holdoff)
{
	int err;

	/* Enabling an enabled patch needs no operation. */
	if (enable) {
		hotpatch_t *t;
		boolean_t enabled;

		mutex_enter(&hotpatch_lock);
		t = (hp != NULL) ? hp : hotpatch_lookup(name);
		enabled = (t != NULL && t->hp_enabled);
		mutex_exit(&hotpatch_lock);
		if (enabled)
			return (0);
	}

	if ((err = hotpatch_op_begin(&hp, name)) != 0)
		return (err);
	hp->hp_holdoff = holdoff;
	err = hotpatch_set_op(hp, enable, stkfloor);
	hp->hp_holdoff = B_FALSE;
	hotpatch_op_end();
	return (err);
}

/*
 * fbt must check a probe's byte before it rewrites it, as fbt_patch() does.
 * Once found, that fbt is kept loaded so that it can't be replaced.
 */
int
hotpatch_fbt_ensure(void)
{
	ddi_modhandle_t modh;
	struct modctl *ctl;
	Sym *sp;
	int err = 0;

	mutex_enter(&hotpatch_fbt_lock);
	if (hotpatch_fbt_fixed)
		goto out;

	if ((err = hotpatch_mod_open("drv/fbt", &modh, &ctl)) != 0)
		goto out;
	if (hotpatch_sym_lookup(ctl->mod_mp, "fbt_patch", 0, HOTPATCH_SYM_FUNC,
	    &sp) != 0 ||
	    hotpatch_sym_lookup(ctl->mod_mp, "fbt_provide_module", 0,
	    HOTPATCH_SYM_FUNC, &sp) != 0) {
		hotpatch_mod_close(modh);
		err = ENOTSUP;
		goto out;
	}
	hotpatch_fbt_native.hsp_start = sp->st_value;
	hotpatch_fbt_native.hsp_size = sp->st_size;
	hotpatch_fbt_modh = modh;
	hotpatch_fbt_fixed = B_TRUE;
out:
	mutex_exit(&hotpatch_fbt_lock);
	if (err != 0) {
		cmn_err(CE_WARN, "hotpatch: fbt can't be used with hot "
		    "patches: error %d", err);
	}
	return (err);
}

/*
 * fbt decodes a function once to find its probe sites and then works from
 * what it found, so a patch written while it is decoding the same function
 * can leave it with a site in the middle of the new jmp. The code it runs to
 * do that counts as busy, first byte included, in every check: its provide
 * function and the instruction decoder.
 */
uint_t
hotpatch_fbt_spans(hotpatch_span_t *sp)
{
	uint_t n = 0;

	if (hotpatch_instr_size.hsp_size != 0)
		sp[n++] = hotpatch_instr_size;
	if (hotpatch_fbt_native.hsp_size != 0)
		sp[n++] = hotpatch_fbt_native;
	return (n);
}

int
hotpatch_register(const hotpatch_desc_t *desc, hotpatch_hdl_t *hdlp)
{
	uintptr_t stkfloor = (uintptr_t)getfp();
	hotpatch_t *hp;
	int err;

	if (hdlp == NULL)
		return (EINVAL);
	if ((err = hotpatch_fbt_ensure()) != 0)
		return (err);
	if ((err = hotpatch_desc_check(desc)) != 0)
		return (err);

	hp = kmem_zalloc(sizeof (*hp), KM_SLEEP);
	hotpatch_report_alloc(hp, desc);
	if (desc->hpd_callbacks != NULL)
		hp->hp_cb = *desc->hpd_callbacks;
	if ((desc->hpd_flags & HOTPATCH_NO_REVERT) != 0)
		hp->hp_flags |= HP_NO_REVERT;
	for (uint_t i = 0; i < desc->hpd_nfuncs; i++) {
		if ((desc->hpd_funcs[i].hpf_flags & HOTPATCH_F_ENTRY) != 0)
			hp->hp_flags |= HP_ENTRY;
	}
	(void) strlcpy(hp->hp_name, desc->hpd_name, sizeof (hp->hp_name));
	if (desc->hpd_platform != NULL) {
		(void) strlcpy(hp->hp_platform, desc->hpd_platform,
		    sizeof (hp->hp_platform));
	}
	hp->hp_verified = (desc->hpd_nrecords != 0);
	if ((hp->hp_ctl = mod_getctl(desc->hpd_modlinkage)) == NULL) {
		hotpatch_free(hp);
		return (EINVAL);
	}
	hp->hp_loadcnt = hp->hp_ctl->mod_loadcnt;

	/*
	 * Resolving can load modules, whose _init may register patches, so
	 * hotpatch_lock isn't held yet.
	 */
	if ((err = hotpatch_resolve(hp, desc)) != 0) {
		hotpatch_free(hp);
		return (err);
	}

	hotpatch_reap();

	/*
	 * The patch goes on the list as soon as it holds the reservation, so
	 * nothing can register a conflicting one while it is being enabled.
	 * Replacement code can report as soon as it is enabled.
	 */
	*hdlp = hp;
	for (uint_t i = 0; ; i++) {
		boolean_t wait = B_FALSE;

		mutex_enter(&hotpatch_lock);
		if (hotpatch_lookup(hp->hp_name) != NULL) {
			err = EEXIST;
		} else if (hotpatch_conflicts(hp)) {
			err = EBUSY;
		} else if ((err = hotpatch_op_begin_locked(hp)) == 0) {
			list_insert_tail(&hotpatch_list, hp);
		} else {
			wait = (err == EAGAIN);
		}
		mutex_exit(&hotpatch_lock);
		if (!wait || i >= hotpatch_op_wait)
			break;
		delay(drv_usectohz(HOTPATCH_OP_WAIT_US));
	}

	if (err == 0) {
		hotpatch_report_wake();
		if ((err = hotpatch_set_op(hp, B_TRUE, stkfloor)) != 0) {
			mutex_enter(&hotpatch_lock);
			list_remove(&hotpatch_list, hp);
			mutex_exit(&hotpatch_lock);
		}
		hotpatch_op_end();
	}

	if (err != 0) {
		*hdlp = NULL;
		hotpatch_free(hp);
		return (err);
	}
	return (0);
}

int
hotpatch_unregister(hotpatch_hdl_t hp)
{
	if (hp == NULL)
		return (EINVAL);

	mutex_enter(&hotpatch_lock);
	if (hp->hp_enabled || hp->hp_draining || hp == hotpatch_op_hp) {
		mutex_exit(&hotpatch_lock);
		return (EBUSY);
	}
	list_remove(&hotpatch_list, hp);
	mutex_exit(&hotpatch_lock);

	hotpatch_free(hp);
	return (0);
}

int
hotpatch_enable(hotpatch_hdl_t hp)
{
	uintptr_t stkfloor = (uintptr_t)getfp();
	int err;

	if (hp == NULL)
		return (EINVAL);
	if ((err = hotpatch_fbt_ensure()) != 0)
		return (err);
	return (hotpatch_set(hp, NULL, B_TRUE, stkfloor, B_FALSE));
}

int
hotpatch_disable(hotpatch_hdl_t hp)
{
	uintptr_t stkfloor = (uintptr_t)getfp();

	if (hp == NULL)
		return (EINVAL);
	return (hotpatch_set(hp, NULL, B_FALSE, stkfloor, B_FALSE));
}

static int
hotpatch_settle_common(hotpatch_t *hp, const char *name, uintptr_t stkfloor)
{
	int err;

	if ((err = hotpatch_op_begin(&hp, name)) != 0)
		return (err);
	if (!hp->hp_enabled)
		err = EINVAL;
	else if (!hp->hp_settled)
		err = hotpatch_settle_op(hp, stkfloor, B_TRUE);
	hotpatch_op_end();
	return (err);
}

int
hotpatch_settle(hotpatch_hdl_t hp)
{
	if (hp == NULL)
		return (EINVAL);
	return (hotpatch_settle_common(hp, NULL,
	    (uintptr_t)getfp()));
}

int
hotpatch_settle_name(const char *name)
{
	return (hotpatch_settle_common(NULL, name,
	    (uintptr_t)getfp()));
}

boolean_t
hotpatch_settled(hotpatch_hdl_t hp)
{
	boolean_t settled;

	mutex_enter(&hotpatch_lock);
	settled = hp->hp_settled;
	mutex_exit(&hotpatch_lock);
	return (settled);
}

void
hotpatch_get_stats(hotpatch_hdl_t hp, hotpatch_stats_t *st)
{
	mutex_enter(&hotpatch_lock);
	*st = hp->hp_stats;
	mutex_exit(&hotpatch_lock);
}

void
hotpatch_registry_init(void)
{
	struct modctl *core = hotpatch_core_module("unix");
	Sym *sp;

	if (core != NULL && hotpatch_sym_lookup(core->mod_mp,
	    "dtrace_instr_size", 0, HOTPATCH_SYM_FUNC, &sp) == 0) {
		hotpatch_instr_size.hsp_start = sp->st_value;
		hotpatch_instr_size.hsp_size = sp->st_size;
	}

	mutex_init(&hotpatch_lock, NULL, MUTEX_DRIVER, NULL);
	mutex_init(&hotpatch_fbt_lock, NULL, MUTEX_DRIVER, NULL);
	list_create(&hotpatch_list, sizeof (hotpatch_t),
	    offsetof(hotpatch_t, hp_node));
	hotpatch_report_start();
}

int
hotpatch_registry_fini(void)
{
	hotpatch_reap();
	mutex_enter(&hotpatch_lock);
	if (!list_is_empty(&hotpatch_list)) {
		mutex_exit(&hotpatch_lock);
		return (EBUSY);
	}
	mutex_exit(&hotpatch_lock);

	hotpatch_mod_close(hotpatch_fbt_modh);
	hotpatch_fbt_modh = NULL;
	hotpatch_fbt_fixed = B_FALSE;
	return (0);
}

void
hotpatch_registry_destroy(void)
{
	hotpatch_report_stop();
	list_destroy(&hotpatch_list);
	mutex_destroy(&hotpatch_fbt_lock);
	mutex_destroy(&hotpatch_lock);
}
