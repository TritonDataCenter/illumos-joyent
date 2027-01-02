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

#ifndef _SYS_HOTPATCH_H
#define	_SYS_HOTPATCH_H

/*
 * Kernel hot patching. A hot patch module is a misc module that carries
 * replacement functions and registers them with the hotpatch driver, which
 * redirects each target function to its replacement. The ioctl interface is
 * used by hotpatchadm(8). Everything under _KERNEL is the API for hot patch
 * modules.
 */

#include <sys/types.h>

#ifdef	__cplusplus
extern "C" {
#endif

#define	HOTPATCH_DEV		"/dev/hotpatch"
#define	HOTPATCH_NAMELEN	64

#define	HOTPATCH_IOC		(('h' << 24) | ('p' << 16) | ('t' << 8))
#define	HOTPATCH_IOC_LIST	(HOTPATCH_IOC | 1)
#define	HOTPATCH_IOC_ENABLE	(HOTPATCH_IOC | 2)
#define	HOTPATCH_IOC_DISABLE	(HOTPATCH_IOC | 3)
#define	HOTPATCH_IOC_FUNCS	(HOTPATCH_IOC | 4)
#define	HOTPATCH_IOC_SETTLE	(HOTPATCH_IOC | 5)
#define	HOTPATCH_IOC_TAG	(HOTPATCH_IOC | 6)

/*
 * A draining patch has been disabled, but threads may still be running its
 * replacement code, so its module can't be unloaded yet.
 */
#define	HOTPATCH_STATE_DISABLED	0
#define	HOTPATCH_STATE_ENABLED	1
#define	HOTPATCH_STATE_DRAINING	2

/* hpi_flags */
#define	HOTPATCH_INFO_SETTLED	0x1	/* enabled; no old ENTRY code runs */
#define	HOTPATCH_INFO_ENTRY	0x2	/* has HOTPATCH_F_ENTRY functions */
#define	HOTPATCH_INFO_NO_REVERT	0x4
#define	HOTPATCH_INFO_VERIFIED	0x8	/* targets matched their records */
#define	HOTPATCH_INFO_QUALIFIED	0x10	/* has a qualification */

#define	HOTPATCH_TAGLEN		128

/*
 * Pause times are in nanoseconds. hpi_tag is what the host's patch client said
 * it installed (HOTPATCH_IOC_TAG), not something the kernel checked.
 */
typedef struct hotpatch_info {
	char		hpi_name[HOTPATCH_NAMELEN];
	char		hpi_module[HOTPATCH_NAMELEN];
	int32_t		hpi_modid;
	uint32_t	hpi_nfuncs;
	uint32_t	hpi_state;
	uint32_t	hpi_flags;
	uint64_t	hpi_reports;
	int64_t		hpi_last_report;
	uint64_t	hpi_pause_last;
	uint64_t	hpi_pause_max;
	char		hpi_platform[HOTPATCH_NAMELEN];
	char		hpi_qual[HOTPATCH_NAMELEN];
	char		hpi_tag[HOTPATCH_TAGLEN];
} hotpatch_info_t;

/*
 * On entry hpl_count is the number of entries hpl_info has room for. On
 * return it is the number of registered patches, which may be larger.
 */
typedef struct hotpatch_list {
	uint32_t	hpl_count;
	uint32_t	hpl_pad;
	uint64_t	hpl_info;
} hotpatch_list_t;

/*
 * Without HOTPATCH_SET_FORCE, disabling a patch that reported within the last
 * hotpatch_disable_holdoff seconds fails with ECANCELED.
 */
#define	HOTPATCH_SET_FORCE	0x1

/* For HOTPATCH_IOC_ENABLE, DISABLE and SETTLE. */
typedef struct hotpatch_name {
	char		hpn_name[HOTPATCH_NAMELEN];
	uint32_t	hpn_flags;
	uint32_t	hpn_pad;
} hotpatch_name_t;

#define	HOTPATCH_WHYMAX		1024

/* hfi_flags */
#define	HOTPATCH_FI_ENTRY	0x1	/* only its first bytes must be idle */

/* A function a patch replaces. */
typedef struct hotpatch_finfo {
	char		hfi_module[HOTPATCH_NAMELEN];
	char		hfi_name[HOTPATCH_NAMELEN];
	uint32_t	hfi_sympos;
	uint32_t	hfi_flags;
	uint64_t	hfi_size;
	char		hfi_why[HOTPATCH_WHYMAX];
} hotpatch_finfo_t;

/*
 * HOTPATCH_IOC_FUNCS: list the functions that patch hfl_patch replaces, with
 * hfl_count and hfl_info used as HOTPATCH_IOC_LIST uses hpl_count and
 * hpl_info. hfl_hpi returns the patch's own entry, read at the same time as
 * its functions.
 */
typedef struct hotpatch_funcs {
	char		hfl_patch[HOTPATCH_NAMELEN];
	uint32_t	hfl_count;
	uint32_t	hfl_pad;
	uint64_t	hfl_info;
	hotpatch_info_t	hfl_hpi;
} hotpatch_funcs_t;

/*
 * HOTPATCH_IOC_TAG: record what the host's patch client installed as this
 * patch, such as the digest of the bundle it verified. The tag must be
 * printable text.
 */
typedef struct hotpatch_tag {
	char		htg_name[HOTPATCH_NAMELEN];
	char		htg_tag[HOTPATCH_TAGLEN];
} hotpatch_tag_t;

#ifdef	_KERNEL

#include <sys/time.h>

struct modlinkage;

/*
 * The version of hotpatch_desc_t and everything it points to. A patch built
 * for another version is refused.
 */
#define	HOTPATCH_VERSION	1

/*
 * A target is named by module and symbol. The module is "unix", "genunix",
 * or a path relative to the module search path such as "fs/zfs". If the
 * module has more than one symbol with this name, sympos selects the nth one
 * in symbol table order, starting at 1. A sympos of 0 requires the name to be
 * unique. A non-zero hpf_size must equal the target's symbol size, so a patch
 * built for one kernel is refused on another whose target differs.
 *
 * By default (HOTPATCH_F_IDLE) a target is switched only when no thread is
 * running, or will return into, its code. HOTPATCH_F_ENTRY declares that the
 * old and new code may run at the same time, so only the bytes overwritten at
 * the start of the target must be idle; it is for functions that some thread
 * is always inside, such as system call dispatchers. hpf_why must then say why
 * the two versions are compatible in both directions; it is shown by
 * hotpatchadm(8). A target with a jump back into those first bytes, such as a
 * loop that starts right after the frame is set up, can't be patched this way.
 */
#define	HOTPATCH_F_IDLE		0x0
#define	HOTPATCH_F_ENTRY	0x1

/*
 * A replacement of any signature, cast to this type. It must have the same
 * signature as its target, which nothing here can check.
 */
typedef void (*hotpatch_funcptr_t)(void);

typedef struct hotpatch_func {
	const char	*hpf_module;
	const char	*hpf_name;
	uint_t		hpf_sympos;
	hotpatch_funcptr_t hpf_new;
	size_t		hpf_size;
	uint_t		hpf_flags;
	const char	*hpf_why;
} hotpatch_func_t;

/*
 * Replacement code that needs a symbol the patch module can't link against,
 * such as a static function or variable in the target, lists it here. The
 * address is stored in *hps_addrp before any function is redirected.
 */
typedef struct hotpatch_sym {
	const char	*hps_module;
	const char	*hps_name;
	uint_t		hps_sympos;
	void		**hps_addrp;
} hotpatch_sym_t;

/*
 * A function no thread may be in when the patch is enabled. With
 * HOTPATCH_F_ENTRY, this covers a thread that would otherwise resume old code
 * at a point before the fix, for example one stopped in a call the old code
 * makes ahead of a check the patch corrects.
 */
typedef struct hotpatch_quiesce {
	const char	*hpq_module;
	const char	*hpq_name;
	uint_t		hpq_sympos;
} hotpatch_quiesce_t;

/*
 * A condition the patch reports with hotpatch_report(). The id is short,
 * lowercase letters, digits and '-', unique within the patch and kept the
 * same across versions of the patch, so log analysis can match on it.
 */
#define	HOTPATCH_COND_IDLEN	32

typedef struct hotpatch_cond {
	const char	*hpc_id;
	const char	*hpc_desc;
} hotpatch_cond_t;

/*
 * A verification record for one target, generated by hp-records from the
 * platform's own module file: the function's bytes as they are in the file,
 * and an entry for each place krtld changed them. At registration the live
 * function must match: each relocated field must hold what krtld computes
 * from the running module's symbols, each rewritten call must hold krtld's
 * replacement, and every other byte must be unchanged. hp-records reads
 * relocatable objects, so there are no records for functions in unix, which
 * is linked as an executable.
 *
 * A relocation entry's hpr_type is its R_AMD64_* type. Its symbol value S is
 * hpr_delta plus the address of hpr_sym: the hpr_sympos'th symbol of that
 * name in the target module's symbol table (or the only one for 0), or with
 * HOTPATCH_RF_EXTERN the address krtld binds the undefined symbol to. An
 * empty hpr_sym adds nothing. Entries of other types are calls krtld
 * rewrites.
 */
#define	HOTPATCH_X_SDT		0x100	/* call to an SDT probe */
#define	HOTPATCH_X_SMAP_ENABLE	0x101	/* call to smap_enable() */
#define	HOTPATCH_X_SMAP_DISABLE	0x102	/* call to smap_disable() */

#define	HOTPATCH_RF_EXTERN	0x1

typedef struct hotpatch_reloc {
	uint32_t	hpr_off;	/* of the field, from the function */
	uint32_t	hpr_type;
	uint32_t	hpr_flags;
	uint32_t	hpr_sympos;
	const char	*hpr_sym;
	int64_t		hpr_delta;
	int64_t		hpr_addend;
} hotpatch_reloc_t;

typedef struct hotpatch_record {
	const char		*hrc_module;
	const char		*hrc_name;
	uint_t			hrc_sympos;
	size_t			hrc_size;
	const uint8_t		*hrc_bytes;
	const hotpatch_reloc_t	*hrc_relocs;
	uint_t			hrc_nrelocs;
} hotpatch_record_t;

/*
 * A qualification profile: the review that found a patch's targets safe to
 * patch on one class of machine, and the asynchronous paths the review
 * covered. At every enable and disable the NMI handlers (function names) and
 * machine-check modules (CPU modules and memory-controller drivers, which
 * supply the handlers and decoders the machine-check path calls) must be
 * exactly those of one of the patch's profiles, or the change is refused. A
 * profile naming an NMI handler this kernel doesn't have can never match.
 */
typedef struct hotpatch_qual {
	const char		*hqf_id;
	const char * const	*hqf_nmi;
	uint_t			hqf_nnmi;
	const char * const	*hqf_mcmods;
	uint_t			hqf_nmcmods;
} hotpatch_qual_t;

/*
 * Callbacks a patch can supply, each passed hcb_arg. They run in kernel
 * thread context with no hotpatch lock held, while the patch module is held.
 * They must not enable, disable or register a patch, or load a module: a load
 * from a callback run by the patch module's _init can wait forever on the
 * module that is being loaded.
 *
 * hcb_pre_enable runs before any text changes and may fail, which fails the
 * enable; load-time fixups, such as filling a table the old code built at
 * boot, belong here. hcb_post_enable runs once the functions are redirected.
 * hcb_pre_disable runs before they are restored, may fail, which fails the
 * disable, and must leave nothing changed. hcb_post_disable runs once they
 * are restored, while replacement code may still be running, so it must not
 * free anything that code uses; it also runs, once, if an enable fails after
 * hcb_pre_enable succeeded. hcb_drained runs once no thread is left in the
 * patch module, which is the place for final cleanup.
 */
typedef struct hotpatch_callbacks {
	int	(*hcb_pre_enable)(void *);
	void	(*hcb_post_enable)(void *);
	int	(*hcb_pre_disable)(void *);
	void	(*hcb_post_disable)(void *);
	void	(*hcb_drained)(void *);
	void	*hcb_arg;
} hotpatch_callbacks_t;

/*
 * HOTPATCH_NO_REVERT: once enabled, the patch can't be disabled, even with
 * HOTPATCH_SET_FORCE; it is removed by rebooting. It is for a patch whose
 * enabling changes state that the old code can't handle.
 */
#define	HOTPATCH_NO_REVERT	0x1

/*
 * hpd_platform must equal the running kernel's version string
 * (utsname.version), every function must have a record in hpd_records and
 * pass it, and the running configuration must match one of the profiles in
 * hpd_quals. A patch without them is refused unless hotpatch_require_records
 * has been cleared, as test systems do.
 *
 * hotpatch_register() copies the descriptor and the tables and strings it
 * points to, so the caller may free them once the call returns. The
 * replacement functions and callbacks must stay loaded for as long as the
 * patch is registered.
 */
typedef struct hotpatch_desc {
	uint_t			hpd_version;
	uint_t			hpd_flags;
	const char		*hpd_name;
	struct modlinkage	*hpd_modlinkage;
	const hotpatch_func_t	*hpd_funcs;
	uint_t			hpd_nfuncs;
	const hotpatch_sym_t	*hpd_syms;
	uint_t			hpd_nsyms;
	const hotpatch_quiesce_t *hpd_quiesce;
	uint_t			hpd_nquiesce;
	const hotpatch_cond_t	*hpd_conds;
	uint_t			hpd_nconds;
	const hotpatch_callbacks_t *hpd_callbacks;
	const char		*hpd_platform;
	const hotpatch_record_t	*hpd_records;
	uint_t			hpd_nrecords;
	const hotpatch_qual_t	*hpd_quals;
	uint_t			hpd_nquals;
} hotpatch_desc_t;

typedef struct hotpatch *hotpatch_hdl_t;

/*
 * hotpatch_register() resolves and enables the patch; call it from _init. The
 * module can't be unloaded while the patch is enabled or draining, and its
 * _fini must call hotpatch_unregister(), which fails with EBUSY in either
 * state. The kernel does unload a module whose _init fails, whatever state its
 * patch is in, so _init must succeed once hotpatch_register() has.
 */
extern int hotpatch_register(const hotpatch_desc_t *, hotpatch_hdl_t *);
extern int hotpatch_unregister(hotpatch_hdl_t);
extern int hotpatch_enable(hotpatch_hdl_t);
extern int hotpatch_disable(hotpatch_hdl_t);

/*
 * An enabled patch with HOTPATCH_F_ENTRY functions is settled once no thread
 * is left in their old code; until then calls already in progress may still
 * be running it. Enabling tries to settle the patch; hotpatch_settle() tries
 * again and fails with EBUSY if old code is still running.
 *
 * Patches are switched one at a time. hotpatch_register() waits for an
 * operation in progress to finish; hotpatch_enable(), hotpatch_disable() and
 * hotpatch_settle() fail with EAGAIN instead.
 */
extern int hotpatch_settle(hotpatch_hdl_t);
extern boolean_t hotpatch_settled(hotpatch_hdl_t);

/*
 * Switching a patch pauses every other CPU while stacks are checked and the
 * text is written. These record the last attempt, in nanoseconds, and the
 * longest pause any attempt has taken.
 */
typedef struct hotpatch_stats {
	uint64_t	hpst_attempts;		/* including retries */
	uint64_t	hpst_refused;		/* found code in use */
	uint64_t	hpst_words;		/* stack words read */
	hrtime_t	hpst_acquire;		/* pausing the CPUs */
	hrtime_t	hpst_scan;		/* checking stacks */
	hrtime_t	hpst_rendezvous;	/* cross-call and write */
	hrtime_t	hpst_release;		/* restarting the CPUs */
	hrtime_t	hpst_pause;		/* all of the above */
	hrtime_t	hpst_pause_max;
} hotpatch_stats_t;

extern void hotpatch_get_stats(hotpatch_hdl_t, hotpatch_stats_t *);

/*
 * A patch's replacement code calls hotpatch_report() with the index of one of
 * its conditions when it refuses input that the code it replaced would have
 * accepted, which usually means someone is trying to exploit the bug.
 * Reports are counted, shown by hotpatchadm(8), fire the
 * sdt:::hotpatch-report DTrace probe, and are logged with the process and
 * zone responsible, at most once per patch every ten seconds. It may be
 * called from interrupt context.
 */
extern void hotpatch_report(hotpatch_hdl_t, uint_t);

#endif	/* _KERNEL */

#ifdef	__cplusplus
}
#endif

#endif	/* _SYS_HOTPATCH_H */
