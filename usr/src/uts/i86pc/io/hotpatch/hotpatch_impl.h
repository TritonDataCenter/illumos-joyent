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

#ifndef _HOTPATCH_IMPL_H
#define	_HOTPATCH_IMPL_H

#include <sys/types.h>
#include <sys/list.h>
#include <sys/modctl.h>
#include <sys/kobj.h>
#include <sys/sunddi.h>
#include <sys/user.h>
#include <sys/hotpatch.h>

#ifdef	__cplusplus
extern "C" {
#endif

#define	HOTPATCH_JMP_LEN	5
#define	HOTPATCH_MAX_FUNCS	256
#define	HOTPATCH_MAX_SYMS	256
#define	HOTPATCH_MAX_QUIESCE	64
#define	HOTPATCH_MAX_CONDS	64
#define	HOTPATCH_MAX_QUALS	8
#define	HOTPATCH_MAX_QUAL_NAMES	32	/* of each kind, in a profile */
#define	HOTPATCH_COND_DESCLEN	256

/*
 * hp_flags. HP_ENTRY is set when any function is HOTPATCH_F_ENTRY: such a
 * patch drains once disabled, and settles once enabled.
 */
typedef enum hotpatch_flags {
	HP_ENTRY	= 1 << 0,
	HP_NO_REVERT	= 1 << 1	/* HOTPATCH_NO_REVERT */
} hotpatch_flags_t;

typedef struct hotpatch_site {
	char		hs_module[HOTPATCH_NAMELEN];
	char		hs_name[HOTPATCH_NAMELEN];
	uint_t		hs_sympos;
	ddi_modhandle_t	hs_modh;
	struct module	*hs_mp;
	uint8_t		*hs_old;
	size_t		hs_oldsize;
	uintptr_t	hs_new;
	size_t		hs_newsize;
	uint8_t		hs_orig[HOTPATCH_JMP_LEN];
	uint8_t		hs_jmp[HOTPATCH_JMP_LEN];
	uint_t		hs_flags;
	char		*hs_why;	/* copied, or NULL */
	size_t		hs_whysize;
} hotpatch_site_t;

typedef struct hotpatch_span {
	uintptr_t	hsp_start;
	size_t		hsp_size;
} hotpatch_span_t;

/* At most this many spans of fbt's own code; see hotpatch_fbt_spans(). */
#define	HOTPATCH_FBT_SPANS	2

typedef struct hotpatch_quiesce_fn {
	ddi_modhandle_t	hq_modh;
	uintptr_t	hq_start;
	size_t		hq_size;
} hotpatch_quiesce_fn_t;

/*
 * The last sample reported for a condition, and its counts; see
 * hotpatch_report.c.
 */
typedef enum hotpatch_sample_state {
	HSM_FREE,
	HSM_BUSY,
	HSM_READY
} hotpatch_sample_state_t;

typedef struct hotpatch_sample {
	volatile uint32_t hsm_state;	/* hotpatch_sample_state_t */
	boolean_t	hsm_intr;
	int32_t		hsm_pid;
	zoneid_t	hsm_zoneid;
	char		hsm_comm[MAXCOMLEN + 1];
} hotpatch_sample_t;

/*
 * A condition's id and description are copied, so the logging thread never
 * reads the patch module, which can be unloaded before it is unregistered.
 */
typedef struct hotpatch_condstat {
	uint64_t	hc_count;
	uint64_t	hc_dropped;	/* samples not taken */
	hotpatch_sample_t hc_sample;
	char		hc_id[HOTPATCH_COND_IDLEN];
	char		hc_desc[HOTPATCH_COND_DESCLEN];
} hotpatch_condstat_t;

/* A copy of a qualification profile, with its NMI handlers resolved. */
typedef struct hotpatch_qualset {
	char		hqs_id[HOTPATCH_NAMELEN];
	uintptr_t	*hqs_nmi;
	uint_t		hqs_nnmi;
	char		(*hqs_mcmods)[MODMAXNAMELEN];
	uint_t		hqs_nmcmods;
	boolean_t	hqs_usable;	/* every NMI handler resolved */
} hotpatch_qualset_t;

struct hotpatch {
	list_node_t	hp_node;
	char		hp_name[HOTPATCH_NAMELEN];
	char		hp_platform[HOTPATCH_NAMELEN];
	char		hp_tag[HOTPATCH_TAGLEN];	/* hotpatch_lock */
	boolean_t	hp_verified;	/* targets matched records */
	struct modctl	*hp_ctl;
	int		hp_loadcnt;	/* hp_ctl->mod_loadcnt at register */
	hotpatch_site_t	*hp_sites;
	uint_t		hp_nsites;
	ddi_modhandle_t	*hp_symmods;
	uint_t		hp_nsymmods;
	hotpatch_quiesce_fn_t *hp_quiesce;
	uint_t		hp_nquiesce;
	hotpatch_flags_t hp_flags;
	hotpatch_callbacks_t hp_cb;
	hotpatch_qualset_t *hp_quals;
	uint_t		hp_nquals;
	uint_t		hp_qmatch;	/* 1 + profile last matched, or 0 */
	uint_t		hp_nconds;
	boolean_t	hp_enabled;
	boolean_t	hp_draining;
	boolean_t	hp_settled;	/* enabled, old ENTRY code idle */
	uint64_t	hp_reports;
	hrtime_t	hp_report_last;	/* gethrtime_waitfree() */
	hotpatch_condstat_t *hp_cstat;	/* hp_nconds + 1, the last unknown */
	hrtime_t	hp_report_logged;	/* under hotpatch_lock */
	uint64_t	hp_reports_logged;	/* hp_reports when logged */
	boolean_t	hp_holdoff;	/* refuse disable after a report */
	hotpatch_stats_t hp_stats;	/* under hotpatch_lock */
};

typedef struct hotpatch hotpatch_t;

/*
 * HOTPATCH_DRAIN only checks that no thread is left in the patch module, and
 * HOTPATCH_SETTLE that none is left in the old body of an ENTRY function.
 */
typedef enum hotpatch_op {
	HOTPATCH_ENABLE,
	HOTPATCH_DISABLE,
	HOTPATCH_DRAIN,
	HOTPATCH_SETTLE
} hotpatch_op_t;

/* Shared between the registry (hotpatch.c) and the device (hotpatch_dev.c). */
extern kmutex_t hotpatch_lock;
extern list_t hotpatch_list;
extern time_t hotpatch_disable_holdoff;

/*
 * Failures the ktest suite can inject into the attempts of the patch named
 * by hotpatch_inject_patch: a CPU in a high-level interrupt handler, a CPU
 * that never arrives, text that changed, no time to scan stacks, and records
 * being required. HP_INJ_REVERT instead lets a NO_REVERT patch be disabled.
 * That patch's attempts aren't retried while one of the first four is set.
 */
typedef enum hotpatch_inject {
	HP_INJ_PIL	= 1 << 0,
	HP_INJ_TIMEOUT	= 1 << 1,
	HP_INJ_STALE	= 1 << 2,
	HP_INJ_BUDGET	= 1 << 3,
	HP_INJ_REQUIRE	= 1 << 4,	/* as if records were required */
	HP_INJ_REVERT	= 1 << 5	/* let a NO_REVERT patch be disabled */
} hotpatch_inject_t;

#define	HP_INJ_SWITCH	\
	(HP_INJ_PIL | HP_INJ_TIMEOUT | HP_INJ_STALE | HP_INJ_BUDGET)

extern volatile hotpatch_inject_t hotpatch_inject;
extern const char *volatile hotpatch_inject_patch;
extern uint_t hotpatch_injected(const hotpatch_t *, uint_t);
extern uint_t hotpatch_retries;
extern hrtime_t hotpatch_scan_timeout;
extern hrtime_t hotpatch_rv_timeout;

extern void hotpatch_registry_init(void);
extern int hotpatch_registry_fini(void);
extern void hotpatch_registry_destroy(void);
extern hotpatch_t *hotpatch_lookup(const char *);
extern int hotpatch_settle_name(const char *);
extern void hotpatch_reap(void);
extern boolean_t hotpatch_held_off(const hotpatch_t *);
extern void hotpatch_report_alloc(hotpatch_t *, const hotpatch_desc_t *);
extern void hotpatch_report_free(hotpatch_t *);
extern void hotpatch_report_start(void);
extern void hotpatch_report_stop(void);
extern void hotpatch_report_wake(void);
extern int hotpatch_set(hotpatch_t *, const char *, boolean_t, uintptr_t,
    boolean_t);
extern kthread_t *hotpatch_op_owner;
extern hotpatch_t *hotpatch_op_hp;
extern int hotpatch_fbt_ensure(void);
extern uint_t hotpatch_fbt_spans(hotpatch_span_t *);
extern struct modctl *hotpatch_core_module(const char *);

/* The symbols hotpatch_sym_lookup() counts. */
typedef enum hotpatch_symkind {
	HOTPATCH_SYM_FUNC,
	HOTPATCH_SYM_FUNC_OR_OBJECT,
	HOTPATCH_SYM_ANY		/* as hp-records counts them */
} hotpatch_symkind_t;

extern int hotpatch_sym_lookup(struct module *, const char *, uint_t,
    hotpatch_symkind_t, Sym **);
extern boolean_t hotpatch_str_ok(const char *, size_t);
extern int hotpatch_mod_open(const char *, ddi_modhandle_t *,
    struct modctl **);
extern void hotpatch_mod_close(ddi_modhandle_t);
extern int hotpatch_resolve(hotpatch_t *, const hotpatch_desc_t *);
extern boolean_t hotpatch_windows_overlap(const hotpatch_site_t *,
    const hotpatch_site_t *);
extern int hotpatch_desc_check(const hotpatch_desc_t *);
extern int hotpatch_verify(hotpatch_t *, const hotpatch_desc_t *);
extern int hotpatch_qual_resolve(hotpatch_t *, const hotpatch_desc_t *);
extern int hotpatch_qual_match(const hotpatch_t *, boolean_t);

/* The list of NMI handlers, in avintr.c, which no header declares. */
struct autovec;
extern struct autovec *nmivect;
extern boolean_t hotpatch_is_mcmod(const char *);
extern void hotpatch_qual_free(hotpatch_t *);

extern int hotpatch_arch_prepare(hotpatch_site_t *);
extern boolean_t hotpatch_arch_contained(uintptr_t, size_t);
extern boolean_t hotpatch_arch_entry_ok(uintptr_t, size_t);
extern int hotpatch_arch_swap(hotpatch_t *, hotpatch_op_t, uintptr_t);

#ifdef	__cplusplus
}
#endif

#endif	/* _HOTPATCH_IMPL_H */
