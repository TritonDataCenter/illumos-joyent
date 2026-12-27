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

#ifndef _HOTPATCH_KTEST_H
#define	_HOTPATCH_KTEST_H

/*
 * Shared by the hotpatch ktest files: the targets in hotpatch_ktest_tgt, the
 * replacements and descriptor most tests use, and the helpers.
 */

#include <sys/ktest.h>
#include <sys/hotpatch.h>

#define	HPK_TGT		"misc/ktest/hotpatch_ktest_tgt"

extern int hptgt_value(void);
extern int hptgt_clone(void);
extern int hptgt_rec_plain(void);
extern int hptgt_rec_reloc(void);
extern void hptgt_loop(int);
extern int hptgt_call_static(void);
extern int hptgt_block(void);
extern void hptgt_wait_blocked(void);
extern void hptgt_unblock(void);
extern boolean_t hptgt_blocked(void);
extern void hptgt_idle(void);
extern volatile boolean_t hptgt_idle_stop;
extern volatile boolean_t hptgt_idle_inside;
extern void hptgt_spin(void *);
extern volatile boolean_t hptgt_spin_stop;
extern volatile uint64_t hptgt_spin_calls;
extern volatile uint64_t hptgt_spin_bad;
extern void hptgt_park_thread(void *);
extern void hptgt_park_arm(void);
extern void hptgt_park_wait(void);
extern void hptgt_park_release(void);

extern struct modlinkage hpk_modlinkage;
extern const hotpatch_func_t hpk_value_funcs[];
extern hotpatch_desc_t hpk_value_desc;
extern volatile uint_t hpk_ffs_calls;

extern int hpk_value(void);
extern int hpk_static_value(void);
extern int hpk_block(void);
extern int hpk_ffs(long);
extern int hpk_jump_out(void);
extern int hpk_jump_reg(void);
extern int hpk_try(const char *, const char *, uint_t, int (*)(void));
extern int hpk_reg_err(const hotpatch_desc_t *);
extern int hpk_release(hotpatch_hdl_t);
extern void hpk_mark_try(const hotpatch_desc_t *, const char *, uintptr_t,
    int *, int *);
extern void hpk_block_thread(void *);
extern boolean_t hpk_redirected(int (*)(void));

extern void hpk_redirect_test(ktest_ctx_hdl_t *);
extern void hpk_static_test(ktest_ctx_hdl_t *);
extern void hpk_busy_test(ktest_ctx_hdl_t *);
extern void hpk_active_test(ktest_ctx_hdl_t *);
extern void hpk_quiesce_test(ktest_ctx_hdl_t *);
extern void hpk_stress_test(ktest_ctx_hdl_t *);
extern void hpk_genunix_test(ktest_ctx_hdl_t *);
extern void hpk_offline_test(ktest_ctx_hdl_t *);
extern void hpk_reject_test(ktest_ctx_hdl_t *);
extern void hpk_abi_test(ktest_ctx_hdl_t *);
extern void hpk_eligible_test(ktest_ctx_hdl_t *);
extern void hpk_inject_test(ktest_ctx_hdl_t *);
extern void hpk_reserve_test(ktest_ctx_hdl_t *);
extern void hpk_qualify_test(ktest_ctx_hdl_t *);
extern void hpk_verify_test(ktest_ctx_hdl_t *);
extern void hpk_fbt_test(ktest_ctx_hdl_t *);
extern void hpk_modes_test(ktest_ctx_hdl_t *);
extern void hpk_callbacks_test(ktest_ctx_hdl_t *);
extern void hpk_report_test(ktest_ctx_hdl_t *);

#endif /* _HOTPATCH_KTEST_H */
