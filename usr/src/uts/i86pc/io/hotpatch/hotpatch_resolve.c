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
 * Finding what a patch names: symbols in loaded modules, whether a target may
 * be patched at all, and whether a descriptor is well formed.
 */

#include <sys/types.h>
#include <sys/errno.h>
#include <sys/modctl.h>
#include <sys/kobj.h>
#include <sys/kmem.h>
#include <sys/ddi.h>
#include <sys/sunddi.h>
#include <sys/cmn_err.h>
#include <sys/sysmacros.h>
#include <sys/hotpatch.h>

#include "hotpatch_impl.h"

static Sym *
hotpatch_sym_at(const struct module *mp, uint_t i)
{
	return ((Sym *)(mp->symtbl + i * mp->symhdr->sh_entsize));
}

static boolean_t
hotpatch_sym_counts(const Sym *sp, hotpatch_symkind_t kind)
{
	uchar_t type = ELF_ST_TYPE(sp->st_info);

	if (kind == HOTPATCH_SYM_ANY)
		return (B_TRUE);
	if (sp->st_shndx == SHN_UNDEF || sp->st_value == 0)
		return (B_FALSE);
	return (type == STT_FUNC ||
	    (kind == HOTPATCH_SYM_FUNC_OR_OBJECT && type == STT_OBJECT));
}

/*
 * Look up name in mp, which holds the symbols krtld exported for the loaded
 * module, counting the matches of this kind in symbol table order.
 */
int
hotpatch_sym_lookup(struct module *mp, const char *name, uint_t sympos,
    hotpatch_symkind_t kind, Sym **symp)
{
	Sym *found = NULL;
	uint_t n = 0;

	if (mp->symtbl == NULL || mp->strings == NULL || mp->symhdr == NULL)
		return (ENOENT);

	for (uint_t i = 1; i < mp->nsyms; i++) {
		Sym *sp = hotpatch_sym_at(mp, i);

		if (!hotpatch_sym_counts(sp, kind) ||
		    strcmp(mp->strings + sp->st_name, name) != 0) {
			continue;
		}

		n++;
		if ((sympos == 0 && n == 1) || n == sympos)
			found = sp;
	}

	if (found == NULL)
		return (ENOENT);
	if (sympos == 0 && n > 1)
		return (ENOTUNIQ);

	*symp = found;
	return (0);
}

/*
 * Find the function in mp that starts at addr.
 */
static int
hotpatch_func_at(struct module *mp, uintptr_t addr, size_t *sizep)
{
	if (mp->symtbl == NULL || mp->symhdr == NULL)
		return (ENOENT);

	for (uint_t i = 1; i < mp->nsyms; i++) {
		Sym *sp = hotpatch_sym_at(mp, i);

		if (ELF_ST_TYPE(sp->st_info) == STT_FUNC &&
		    sp->st_shndx != SHN_UNDEF && sp->st_value == addr &&
		    sp->st_size != 0) {
			*sizep = sp->st_size;
			return (0);
		}
	}
	return (ENOENT);
}

struct modctl *
hotpatch_core_module(const char *name)
{
	struct modctl *mcp = &modules;

	mutex_enter(&mod_lock);
	do {
		if (mcp->mod_mp != NULL &&
		    strcmp(mcp->mod_modname, name) == 0) {
			mutex_exit(&mod_lock);
			return (mcp);
		}
	} while ((mcp = mcp->mod_next) != &modules);
	mutex_exit(&mod_lock);

	return (NULL);
}

/*
 * unix and genunix are never unloaded and have no path to open, so they are
 * found by name and *modhp is NULL. Anything else is held with ddi_modopen().
 */
int
hotpatch_mod_open(const char *name, ddi_modhandle_t *modhp,
    struct modctl **ctlp)
{
	ddi_modhandle_t modh;
	int err;

	if (strcmp(name, "unix") == 0 || strcmp(name, "genunix") == 0) {
		if ((*ctlp = hotpatch_core_module(name)) == NULL)
			return (ENOENT);
		*modhp = NULL;
		return (0);
	}

	if (strchr(name, '/') == NULL)
		return (EINVAL);

	if ((modh = ddi_modopen(name, KRTLD_MODE_FIRST, &err)) == NULL)
		return (err != 0 ? err : ENOENT);

	/* A ddi_modhandle_t is the module's modctl. */
	*ctlp = (struct modctl *)modh;
	*modhp = modh;
	return (0);
}

void
hotpatch_mod_close(ddi_modhandle_t modh)
{
	if (modh != NULL)
		(void) ddi_modclose(modh);
}

/*
 * Opening the patch module itself from its own _init would wait on the
 * module busy hold this thread already has, so targets are checked by name
 * before anything is opened.
 */
static int
hotpatch_target_ok(const hotpatch_t *hp, const char *path)
{
	const char *base = strrchr(path, '/');

	base = (base == NULL) ? path : base + 1;
	if (strcmp(base, hp->hp_ctl->mod_modname) == 0)
		return (EINVAL);
	if (strcmp(base, "hotpatch") == 0)
		return (EPERM);
	return (0);
}

/*
 * Code the switch itself runs, code that runs in probe or debugger context,
 * and the interrupt and trap paths whose frames aren't on thread stacks can't
 * be shown to be idle, so it may be neither replaced nor quiesced. This list
 * catches the obvious cases; the qualification record of each patch covers
 * the rest for the platform it was built for.
 */
static const char * const hotpatch_deny_mods[] = {
	"hotpatch", "dtrace", "fbt", "sdt", "kmdbmod"
};

static const char * const hotpatch_deny_names[] = {
	"pause_cpus", "start_cpus", "cpu_pause", "mach_cpu_pause",
	"bcmp", "bcopy", "memcmp", "memcpy", "intr_clear", "intr_restore",
	"__cpuid_insn", "swtch", "swtch_to", "resume", "resume_from_intr",
	"resume_from_zombie", "switch_sp_and_call", "trap", "kern_gpfault",
	"do_interrupt", "nmiint", "mcetrap", "cmnint", "cmntrap",
	"_interrupt", "send_dirint"
};

static const char * const hotpatch_deny_prefixes[] = {
	"dtrace_", "kdi_", "xc_", "cmi_", "apic_", "apix_", "x2apic_",
	"local_x2apic_", "local_apic_",
	"gethrtime", "tsc_", "av_dispatch", "hilevel_intr", "intr_thread",
	"dispatch_hilevel", "dispatch_softint", "hotpatch_", "tr_",
	"_sys_rtt", "sys_syscall", "sys_sysenter", "brand_sys_"
};

static boolean_t
hotpatch_name_denied(const char *name)
{
	for (size_t i = 0; i < ARRAY_SIZE(hotpatch_deny_names); i++) {
		if (strcmp(name, hotpatch_deny_names[i]) == 0)
			return (B_TRUE);
	}
	for (size_t i = 0; i < ARRAY_SIZE(hotpatch_deny_prefixes); i++) {
		const char *pfx = hotpatch_deny_prefixes[i];

		if (strncmp(name, pfx, strlen(pfx)) == 0)
			return (B_TRUE);
	}
	return (strstr(name, "_kdi_") != NULL);
}

/*
 * Every function symbol that overlaps the target counts, so an alias such as
 * bcopy_altentry, or a label inside a denied function such as sr_sup, can't
 * be used to reach it. A label without a size covers its first byte.
 */
static int
hotpatch_eligible(struct module *mp, const char *path, const Sym *target)
{
	const char *base = strrchr(path, '/');

	base = (base == NULL) ? path : base + 1;
	for (size_t i = 0; i < ARRAY_SIZE(hotpatch_deny_mods); i++) {
		if (strcmp(base, hotpatch_deny_mods[i]) == 0)
			return (EPERM);
	}
	for (uint_t i = 1; i < mp->nsyms; i++) {
		Sym *sp = hotpatch_sym_at(mp, i);
		size_t size = MAX(sp->st_size, 1);

		if (ELF_ST_TYPE(sp->st_info) == STT_FUNC &&
		    sp->st_value < target->st_value + target->st_size &&
		    target->st_value < sp->st_value + size &&
		    hotpatch_name_denied(mp->strings + sp->st_name)) {
			return (EPERM);
		}
	}
	return (0);
}

/*
 * A function gcc has cloned or split ("name.part.0", "name.cold") has code
 * outside the symbol, which neither the jmp nor the idle check would cover.
 */
static boolean_t
hotpatch_has_clone(struct module *mp, const char *name)
{
	size_t len = strlen(name);

	for (uint_t i = 1; i < mp->nsyms; i++) {
		Sym *sp = hotpatch_sym_at(mp, i);
		const char *sn = mp->strings + sp->st_name;

		if (ELF_ST_TYPE(sp->st_info) == STT_FUNC &&
		    strncmp(sn, name, len) == 0 && sn[len] == '.') {
			return (B_TRUE);
		}
	}
	return (B_FALSE);
}

/* The symbol must be non-empty and lie entirely in the module's text. */
static boolean_t
hotpatch_in_text(const struct module *mp, uintptr_t start, size_t size)
{
	uintptr_t text = (uintptr_t)mp->text;

	return (size != 0 && start >= text && start - text < mp->text_size &&
	    size <= mp->text_size - (start - text));
}

/*
 * Look up and check a function to be replaced or quiesced.
 */
static int
hotpatch_resolve_code(struct module *mp, const char *path, const char *name,
    uint_t sympos, Sym **spp)
{
	Sym *sp;
	int err;

	if ((err = hotpatch_sym_lookup(mp, name, sympos, HOTPATCH_SYM_FUNC,
	    &sp)) != 0) {
		return (err);
	}
	if ((err = hotpatch_eligible(mp, path, sp)) != 0)
		return (err);
	if (!hotpatch_in_text(mp, sp->st_value, sp->st_size))
		return (EINVAL);
	if (hotpatch_has_clone(mp, name))
		return (ENOTSUP);
	*spp = sp;
	return (0);
}

boolean_t
hotpatch_windows_overlap(const hotpatch_site_t *a, const hotpatch_site_t *b)
{
	uintptr_t pa = (uintptr_t)a->hs_old, pb = (uintptr_t)b->hs_old;

	return (pa < pb + HOTPATCH_JMP_LEN && pb < pa + HOTPATCH_JMP_LEN);
}

static int
hotpatch_resolve_func(hotpatch_t *hp, const hotpatch_func_t *hpf,
    hotpatch_site_t *hs)
{
	struct module *owner = hp->hp_ctl->mod_mp;
	struct modctl *ctl;
	Sym *sp;
	int err;

	if (hpf->hpf_module == NULL || hpf->hpf_name == NULL ||
	    hpf->hpf_new == NULL) {
		return (EINVAL);
	}
	if (strlcpy(hs->hs_module, hpf->hpf_module, sizeof (hs->hs_module)) >=
	    sizeof (hs->hs_module) ||
	    strlcpy(hs->hs_name, hpf->hpf_name, sizeof (hs->hs_name)) >=
	    sizeof (hs->hs_name)) {
		return (ENAMETOOLONG);
	}

	if ((err = hotpatch_target_ok(hp, hs->hs_module)) != 0)
		return (err);
	if ((err = hotpatch_mod_open(hs->hs_module, &hs->hs_modh, &ctl)) != 0)
		return (err);

	hs->hs_sympos = hpf->hpf_sympos;
	hs->hs_mp = ctl->mod_mp;
	if ((err = hotpatch_resolve_code(hs->hs_mp, hs->hs_module, hs->hs_name,
	    hpf->hpf_sympos, &sp)) != 0) {
		return (err);
	}

	if (hpf->hpf_size != 0 && sp->st_size != hpf->hpf_size)
		return (ENOTSUP);

	hs->hs_old = (uint8_t *)sp->st_value;
	hs->hs_oldsize = sp->st_size;

	hs->hs_flags = hpf->hpf_flags;
	if (hpf->hpf_why != NULL) {
		hs->hs_whysize = strlen(hpf->hpf_why) + 1;
		hs->hs_why = kmem_alloc(hs->hs_whysize, KM_SLEEP);
		bcopy(hpf->hpf_why, hs->hs_why, hs->hs_whysize);
	}
	hs->hs_new = (uintptr_t)hpf->hpf_new;
	if (hotpatch_func_at(owner, hs->hs_new, &hs->hs_newsize) != 0 ||
	    !hotpatch_in_text(owner, hs->hs_new, hs->hs_newsize)) {
		return (EINVAL);
	}
	if (!hotpatch_arch_contained(hs->hs_new, hs->hs_newsize)) {
		cmn_err(CE_WARN, "hotpatch: %s: %s's replacement jumps out of "
		    "itself", hp->hp_name, hs->hs_name);
		return (EINVAL);
	}
	if ((hs->hs_flags & HOTPATCH_F_ENTRY) != 0 &&
	    !hotpatch_arch_entry_ok((uintptr_t)hs->hs_old, hs->hs_oldsize)) {
		cmn_err(CE_WARN, "hotpatch: %s: %s can't be an entry function: "
		    "it may jump back into its first bytes", hp->hp_name,
		    hs->hs_name);
		return (ENOTSUP);
	}

	return (hotpatch_arch_prepare(hs));
}

static int
hotpatch_resolve_quiesce(hotpatch_t *hp, const hotpatch_desc_t *desc)
{
	hp->hp_nquiesce = desc->hpd_nquiesce;
	hp->hp_quiesce = kmem_zalloc(hp->hp_nquiesce *
	    sizeof (*hp->hp_quiesce), KM_SLEEP);
	for (uint_t i = 0; i < hp->hp_nquiesce; i++) {
		const hotpatch_quiesce_t *hpq = &desc->hpd_quiesce[i];
		hotpatch_quiesce_fn_t *hq = &hp->hp_quiesce[i];
		struct modctl *ctl;
		Sym *sp;
		int err;

		if (hpq->hpq_module == NULL || hpq->hpq_name == NULL)
			return (EINVAL);
		if ((err = hotpatch_target_ok(hp, hpq->hpq_module)) != 0 ||
		    (err = hotpatch_mod_open(hpq->hpq_module, &hq->hq_modh,
		    &ctl)) != 0 ||
		    (err = hotpatch_resolve_code(ctl->mod_mp, hpq->hpq_module,
		    hpq->hpq_name, hpq->hpq_sympos, &sp)) != 0) {
			cmn_err(CE_WARN, "hotpatch: %s: can't resolve %s`%s: "
			    "error %d", hp->hp_name, hpq->hpq_module,
			    hpq->hpq_name, err);
			return (err);
		}
		hq->hq_start = sp->st_value;
		hq->hq_size = sp->st_size;
	}
	return (0);
}

int
hotpatch_resolve(hotpatch_t *hp, const hotpatch_desc_t *desc)
{
	void **addrs = NULL;
	size_t addrsz = desc->hpd_nsyms * sizeof (*addrs);
	int err = 0;

	hp->hp_nsites = desc->hpd_nfuncs;
	hp->hp_sites = kmem_zalloc(hp->hp_nsites * sizeof (*hp->hp_sites),
	    KM_SLEEP);
	for (uint_t i = 0; i < hp->hp_nsites; i++) {
		hotpatch_site_t *hs = &hp->hp_sites[i];

		if ((err = hotpatch_resolve_func(hp, &desc->hpd_funcs[i],
		    hs)) != 0) {
			cmn_err(CE_WARN, "hotpatch: %s: can't patch %s`%s: "
			    "error %d", hp->hp_name,
			    desc->hpd_funcs[i].hpf_module != NULL ?
			    desc->hpd_funcs[i].hpf_module : "?",
			    desc->hpd_funcs[i].hpf_name != NULL ?
			    desc->hpd_funcs[i].hpf_name : "?", err);
			return (err);
		}
		for (uint_t j = 0; j < i; j++) {
			if (hotpatch_windows_overlap(&hp->hp_sites[j], hs))
				return (EINVAL);
		}
	}

	if ((err = hotpatch_verify(hp, desc)) != 0 ||
	    (err = hotpatch_qual_resolve(hp, desc)) != 0) {
		return (err);
	}

	if (desc->hpd_nquiesce != 0 &&
	    (err = hotpatch_resolve_quiesce(hp, desc)) != 0) {
		return (err);
	}

	if (desc->hpd_nsyms == 0)
		return (0);

	/* Nothing is stored through hps_addrp unless every symbol resolves. */
	hp->hp_nsymmods = desc->hpd_nsyms;
	hp->hp_symmods = kmem_zalloc(hp->hp_nsymmods * sizeof (*hp->hp_symmods),
	    KM_SLEEP);
	addrs = kmem_zalloc(addrsz, KM_SLEEP);
	for (uint_t i = 0; i < desc->hpd_nsyms; i++) {
		const hotpatch_sym_t *hps = &desc->hpd_syms[i];
		struct modctl *ctl;
		Sym *sp;

		if (hps->hps_module == NULL || hps->hps_name == NULL ||
		    hps->hps_addrp == NULL) {
			err = EINVAL;
			break;
		}
		if ((err = hotpatch_target_ok(hp, hps->hps_module)) != 0 ||
		    (err = hotpatch_mod_open(hps->hps_module,
		    &hp->hp_symmods[i], &ctl)) != 0 ||
		    (err = hotpatch_sym_lookup(ctl->mod_mp, hps->hps_name,
		    hps->hps_sympos, HOTPATCH_SYM_FUNC_OR_OBJECT, &sp)) != 0) {
			cmn_err(CE_WARN, "hotpatch: %s: can't resolve %s`%s: "
			    "error %d", hp->hp_name, hps->hps_module,
			    hps->hps_name, err);
			break;
		}
		addrs[i] = (void *)sp->st_value;
	}

	if (err == 0) {
		for (uint_t i = 0; i < desc->hpd_nsyms; i++)
			*desc->hpd_syms[i].hps_addrp = addrs[i];
	}
	kmem_free(addrs, addrsz);
	return (err);
}

/* A string that is set, isn't empty and fits in max bytes. */
boolean_t
hotpatch_str_ok(const char *str, size_t max)
{
	return (str != NULL && str[0] != '\0' && strnlen(str, max) < max);
}

static boolean_t
hotpatch_cond_id_ok(const char *id)
{
	size_t n;

	if (!hotpatch_str_ok(id, HOTPATCH_COND_IDLEN))
		return (B_FALSE);
	for (n = 0; id[n] != '\0'; n++) {
		char c = id[n];

		if ((c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-')
			return (B_FALSE);
	}
	return (B_TRUE);
}

/*
 * EINVAL means the descriptor is malformed; ENOTSUP means it asks for
 * something this framework doesn't have, such as another version or an
 * unknown flag.
 */
int
hotpatch_desc_check(const hotpatch_desc_t *d)
{
	if (d == NULL)
		return (EINVAL);
	if (d->hpd_version != HOTPATCH_VERSION)
		return (ENOTSUP);

	if (!hotpatch_str_ok(d->hpd_name, HOTPATCH_NAMELEN) ||
	    d->hpd_modlinkage == NULL || d->hpd_funcs == NULL ||
	    d->hpd_nfuncs == 0 || d->hpd_nfuncs > HOTPATCH_MAX_FUNCS ||
	    d->hpd_nsyms > HOTPATCH_MAX_SYMS ||
	    (d->hpd_nsyms != 0 && d->hpd_syms == NULL) ||
	    d->hpd_nquiesce > HOTPATCH_MAX_QUIESCE ||
	    (d->hpd_nquiesce != 0 && d->hpd_quiesce == NULL) ||
	    d->hpd_nconds > HOTPATCH_MAX_CONDS ||
	    (d->hpd_nconds != 0 && d->hpd_conds == NULL) ||
	    d->hpd_nquals > HOTPATCH_MAX_QUALS ||
	    (d->hpd_nquals != 0 && d->hpd_quals == NULL) ||
	    (d->hpd_platform != NULL &&
	    !hotpatch_str_ok(d->hpd_platform, HOTPATCH_NAMELEN)) ||
	    d->hpd_nrecords > HOTPATCH_MAX_FUNCS ||
	    (d->hpd_nrecords != 0 && d->hpd_records == NULL)) {
		return (EINVAL);
	}
	if ((d->hpd_flags & ~HOTPATCH_NO_REVERT) != 0)
		return (ENOTSUP);

	for (uint_t i = 0; i < d->hpd_nfuncs; i++) {
		const hotpatch_func_t *hpf = &d->hpd_funcs[i];

		if ((hpf->hpf_flags & ~HOTPATCH_F_ENTRY) != 0)
			return (ENOTSUP);
		if (hpf->hpf_why == NULL) {
			if ((hpf->hpf_flags & HOTPATCH_F_ENTRY) != 0)
				return (EINVAL);
		} else if (!hotpatch_str_ok(hpf->hpf_why, HOTPATCH_WHYMAX)) {
			return (EINVAL);
		}
	}

	for (uint_t i = 0; i < d->hpd_nconds; i++) {
		const hotpatch_cond_t *hpc = &d->hpd_conds[i];

		if (!hotpatch_cond_id_ok(hpc->hpc_id) ||
		    !hotpatch_str_ok(hpc->hpc_desc, HOTPATCH_COND_DESCLEN)) {
			return (EINVAL);
		}
		for (uint_t j = 0; j < i; j++) {
			if (strcmp(d->hpd_conds[j].hpc_id, hpc->hpc_id) == 0)
				return (EINVAL);
		}
	}
	return (0);
}
