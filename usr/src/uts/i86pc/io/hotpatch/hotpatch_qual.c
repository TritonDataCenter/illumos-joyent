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
 * Checking that the system is still configured the way a patch was
 * qualified. NMI and machine-check handlers run on stacks the idle check
 * can't see, so a patch is only safe while the handlers are those one of its
 * profiles covered. The NMI handlers are compared with CPUs paused, so none can
 * be registered during the check; the machine-check modules, which supply
 * the handlers that path calls through their ops vectors, are compared with
 * cpu_lock held, just before.
 */

#include <sys/types.h>
#include <sys/errno.h>
#include <sys/modctl.h>
#include <sys/cpuvar.h>
#include <sys/kmem.h>
#include <sys/avintr.h>
#include <sys/cmn_err.h>
#include <sys/sysmacros.h>
#include <sys/hotpatch.h>

#include "hotpatch_impl.h"

static int
hotpatch_qual_check(const hotpatch_qual_t *q)
{
	if (!hotpatch_str_ok(q->hqf_id, HOTPATCH_NAMELEN) ||
	    q->hqf_nnmi > HOTPATCH_MAX_QUAL_NAMES ||
	    (q->hqf_nnmi != 0 && q->hqf_nmi == NULL) ||
	    q->hqf_nmcmods > HOTPATCH_MAX_QUAL_NAMES ||
	    (q->hqf_nmcmods != 0 && q->hqf_mcmods == NULL)) {
		return (EINVAL);
	}
	for (uint_t i = 0; i < q->hqf_nnmi; i++) {
		if (!hotpatch_str_ok(q->hqf_nmi[i], HOTPATCH_NAMELEN))
			return (EINVAL);
	}
	for (uint_t i = 0; i < q->hqf_nmcmods; i++) {
		if (!hotpatch_str_ok(q->hqf_mcmods[i], MODMAXNAMELEN))
			return (EINVAL);
		for (uint_t j = 0; j < i; j++) {
			if (strcmp(q->hqf_mcmods[i], q->hqf_mcmods[j]) == 0)
				return (EINVAL);
		}
	}
	return (0);
}

/*
 * Check the profiles' shape, copy them and find their NMI handlers. Done
 * before the patch is registered, so the paused check only compares addresses
 * and names. A profile with a handler this kernel lacks is kept but can't
 * match; a patch none of whose profiles can match is refused.
 */
int
hotpatch_qual_resolve(hotpatch_t *hp, const hotpatch_desc_t *desc)
{
	const hotpatch_qual_t *qs = desc->hpd_quals;
	uint_t nq = desc->hpd_nquals, usable = 0;
	int err;

	for (uint_t i = 0; i < nq; i++) {
		if ((err = hotpatch_qual_check(&qs[i])) != 0)
			return (err);
		for (uint_t j = 0; j < i; j++) {
			if (strcmp(qs[i].hqf_id, qs[j].hqf_id) == 0)
				return (EINVAL);
		}
	}

	if (nq == 0)
		return (0);

	hp->hp_quals = kmem_zalloc(nq * sizeof (*hp->hp_quals), KM_SLEEP);
	hp->hp_nquals = nq;
	for (uint_t i = 0; i < nq; i++) {
		const hotpatch_qual_t *q = &qs[i];
		hotpatch_qualset_t *hqs = &hp->hp_quals[i];

		(void) strlcpy(hqs->hqs_id, q->hqf_id, sizeof (hqs->hqs_id));
		hqs->hqs_nmcmods = q->hqf_nmcmods;
		if (hqs->hqs_nmcmods != 0) {
			hqs->hqs_mcmods = kmem_zalloc(hqs->hqs_nmcmods *
			    sizeof (*hqs->hqs_mcmods), KM_SLEEP);
		}
		for (uint_t j = 0; j < q->hqf_nmcmods; j++) {
			(void) strlcpy(hqs->hqs_mcmods[j], q->hqf_mcmods[j],
			    MODMAXNAMELEN);
		}
		hqs->hqs_nnmi = q->hqf_nnmi;
		if (hqs->hqs_nnmi != 0) {
			hqs->hqs_nmi = kmem_zalloc(hqs->hqs_nnmi *
			    sizeof (*hqs->hqs_nmi), KM_SLEEP);
		}
		hqs->hqs_usable = B_TRUE;
		for (uint_t j = 0; j < q->hqf_nnmi; j++) {
			/* modgetsymvalue() doesn't modify the name. */
			if ((hqs->hqs_nmi[j] = modgetsymvalue(
			    (char *)q->hqf_nmi[j], 0)) == 0) {
				cmn_err(CE_NOTE, "hotpatch: %s: profile %s "
				    "names NMI handler %s, which isn't loaded",
				    hp->hp_name, hqs->hqs_id, q->hqf_nmi[j]);
				hqs->hqs_usable = B_FALSE;
			}
		}
		if (hqs->hqs_usable)
			usable++;
	}
	if (usable == 0) {
		cmn_err(CE_WARN, "hotpatch: %s: none of its qualification "
		    "profiles can match this machine", hp->hp_name);
		return (ENOTSUP);
	}
	return (0);
}

void
hotpatch_qual_free(hotpatch_t *hp)
{
	for (uint_t i = 0; i < hp->hp_nquals; i++) {
		hotpatch_qualset_t *hqs = &hp->hp_quals[i];

		if (hqs->hqs_nmi != NULL) {
			kmem_free(hqs->hqs_nmi,
			    hqs->hqs_nnmi * sizeof (*hqs->hqs_nmi));
		}
		if (hqs->hqs_mcmods != NULL) {
			kmem_free(hqs->hqs_mcmods,
			    hqs->hqs_nmcmods * sizeof (*hqs->hqs_mcmods));
		}
	}
	if (hp->hp_quals != NULL) {
		kmem_free(hp->hp_quals,
		    hp->hp_nquals * sizeof (*hp->hp_quals));
	}
}

static boolean_t
hotpatch_qual_has_mcmod(const hotpatch_qualset_t *hqs, const char *name)
{
	for (uint_t i = 0; i < hqs->hqs_nmcmods; i++) {
		if (strcmp(hqs->hqs_mcmods[i], name) == 0)
			return (B_TRUE);
	}
	return (B_FALSE);
}

/*
 * Memory-controller drivers that register the error handlers or address
 * decoders the machine-check path calls through cmi. imcstub only attaches
 * imc, which is listed.
 */
static const char * const hotpatch_mc_drivers[] = {
	"imc", "intel_nhm", "intel_nb5000", "mc-amd"
};

boolean_t
hotpatch_is_mcmod(const char *name)
{
	/* CPU modules: cpu.<vendor>... and cpu_ms.<vendor>... */
	if (strncmp(name, "cpu.", strlen("cpu.")) == 0 ||
	    strncmp(name, "cpu_ms.", strlen("cpu_ms.")) == 0) {
		return (B_TRUE);
	}
	for (size_t i = 0; i < ARRAY_SIZE(hotpatch_mc_drivers); i++) {
		if (strcmp(name, hotpatch_mc_drivers[i]) == 0)
			return (B_TRUE);
	}
	return (B_FALSE);
}

/*
 * The loaded machine-check modules must be exactly the profile's. Called with
 * cpu_lock held, which bringing a CPU online holds while it loads and binds
 * that CPU's modules, and again once CPUs are paused (paused set), since a
 * memory-controller driver can load and register without it. A paused walk
 * can't take mod_lock and doesn't need it: modctls are never freed and are
 * linked into the list by single stores, and a driver is marked loaded before
 * it can register its handlers.
 */
static boolean_t
hotpatch_qual_mcmods_ok(const hotpatch_qualset_t *hqs, boolean_t paused)
{
	struct modctl *mcp = &modules;
	uint_t seen = 0;
	boolean_t ok = B_TRUE;

	ASSERT(MUTEX_HELD(&cpu_lock));

	if (!paused)
		mutex_enter(&mod_lock);
	do {
		const char *name = mcp->mod_modname;

		if (mcp->mod_loaded == 0 || name == NULL ||
		    !hotpatch_is_mcmod(name)) {
			continue;
		}
		if (hotpatch_qual_has_mcmod(hqs, name))
			seen++;
		else
			ok = B_FALSE;
	} while ((mcp = mcp->mod_next) != &modules);
	if (!paused)
		mutex_exit(&mod_lock);

	/* The profile's names are distinct, so this is set equality. */
	return (ok && seen == hqs->hqs_nmcmods);
}

/*
 * The registered NMI handlers must be exactly the profile's. Called with CPUs
 * paused: it takes no locks, and add_nmintr() links an entry only once it is
 * filled in, so the list is consistent wherever its writer stopped.
 */
static boolean_t
hotpatch_qual_nmi_ok(const hotpatch_qualset_t *hqs)
{
	for (struct autovec *av = nmivect; av != NULL; av = av->av_link) {
		uintptr_t fn = (uintptr_t)av->av_vector;
		boolean_t known = B_FALSE;

		for (uint_t i = 0; i < hqs->hqs_nnmi; i++) {
			if (hqs->hqs_nmi[i] == fn)
				known = B_TRUE;
		}
		if (!known)
			return (B_FALSE);
	}
	for (uint_t i = 0; i < hqs->hqs_nnmi; i++) {
		boolean_t present = B_FALSE;

		for (struct autovec *av = nmivect; av != NULL;
		    av = av->av_link) {
			if ((uintptr_t)av->av_vector == hqs->hqs_nmi[i])
				present = B_TRUE;
		}
		if (!present)
			return (B_FALSE);
	}
	return (B_TRUE);
}

/*
 * The first usable profile the machine matches, or -1. Unpaused, with
 * cpu_lock held, only the machine-check modules are compared, as an early
 * refusal; paused, a profile must match in both its lists.
 */
int
hotpatch_qual_match(const hotpatch_t *hp, boolean_t paused)
{
	for (uint_t i = 0; i < hp->hp_nquals; i++) {
		const hotpatch_qualset_t *hqs = &hp->hp_quals[i];

		if (!hqs->hqs_usable || !hotpatch_qual_mcmods_ok(hqs, paused))
			continue;
		if (!paused || hotpatch_qual_nmi_ok(hqs))
			return ((int)i);
	}
	return (-1);
}
