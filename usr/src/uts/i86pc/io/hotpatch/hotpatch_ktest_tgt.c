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
 * Functions for hotpatch_ktest to patch. They live in their own module
 * because a patch can't target the module that registers it.
 */

#include <sys/types.h>
#include <sys/modctl.h>
#include <sys/ksynch.h>
#include <sys/ddi.h>
#include <sys/sunddi.h>
#include <sys/atomic.h>
#include <sys/thread.h>
#include <sys/cpu.h>
#include <sys/cpuvar.h>
#include <sys/cmn_err.h>

static kmutex_t hptgt_lock;
static kcondvar_t hptgt_cv;
static boolean_t hptgt_inside;
static boolean_t hptgt_release;
static volatile int hptgt_static_rv = 3;

volatile boolean_t hptgt_spin_stop;
volatile uint64_t hptgt_spin_calls;
volatile uint64_t hptgt_spin_bad;

int
hptgt_value(void)
{
	return (1);
}

/* Kept out of line so hotpatch_ktest can find and patch it. */
static int __attribute__((noinline))
hptgt_static_value(void)
{
	return (hptgt_static_rv);
}

int
hptgt_call_static(void)
{
	return (hptgt_static_value());
}

int
hptgt_clone(void)
{
	return (1);
}

/*
 * A local symbol named the way gcc names a split-off part of hptgt_clone(),
 * and a function symbol with no size.
 */
__asm__(
	"\t.text\n"
	"\t.type\thptgt_clone.part.0, @function\n"
	"hptgt_clone.part.0:\n"
	"\tret\n"
	"\t.size\thptgt_clone.part.0, 1\n"
	"\t.globl\thptgt_nosize\n"
	"\t.type\thptgt_nosize, @function\n"
	"hptgt_nosize:\n"
	"\tret\n");

/*
 * A function whose loop starts at its fifth byte, inside what a jmp to a
 * replacement would overwrite.
 */
__asm__(
	"\t.text\n"
	"\t.globl\thptgt_loop\n"
	"\t.type\thptgt_loop, @function\n"
	"hptgt_loop:\n"
	"\tpushq\t%rbp\n"
	"\tmovq\t%rsp, %rbp\n"
	"1:\tdecl\t%edi\n"
	"\tjg\t1b\n"
	"\tpopq\t%rbp\n"
	"\tret\n"
	"\t.size\thptgt_loop, .-hptgt_loop\n");

/*
 * Functions with known bytes, whose records are in hotpatch_ktest_desc.c. The
 * second has a call to another module and a reference to data in this one for
 * krtld to relocate.
 */
__asm__(
	"\t.data\n"
	"\t.globl\thptgt_rec_data\n"
	"\t.type\thptgt_rec_data, @object\n"
	"\t.align\t8\n"
	"hptgt_rec_data:\n"
	"\t.quad\t1\n"
	"\t.size\thptgt_rec_data, 8\n"
	"\t.text\n"
	"\t.globl\thptgt_rec_plain\n"
	"\t.type\thptgt_rec_plain, @function\n"
	"hptgt_rec_plain:\n"
	"\tpushq\t%rbp\n"
	"\tmovq\t%rsp, %rbp\n"
	"\tmovl\t$1, %eax\n"
	"\tpopq\t%rbp\n"
	"\tret\n"
	"\t.size\thptgt_rec_plain, .-hptgt_rec_plain\n"
	"\t.globl\thptgt_rec_reloc\n"
	"\t.type\thptgt_rec_reloc, @function\n"
	"hptgt_rec_reloc:\n"
	"\tpushq\t%rbp\n"
	"\tmovq\t%rsp, %rbp\n"
	"\tcall\tmembar_consumer\n"
	"\tmovl\thptgt_rec_data(%rip), %eax\n"
	"\tpopq\t%rbp\n"
	"\tret\n"
	"\t.size\thptgt_rec_reloc, .-hptgt_rec_reloc\n");

/*
 * A thread that calls hptgt_value() until hptgt_spin_stop is set, counting
 * calls that return neither the original nor the patched value. It lives
 * here rather than in hotpatch_ktest so that disabling a patch doesn't find
 * it in the patch module. The call goes through a pointer so that it can't
 * be inlined, and the thread sleeps between bursts so that a test with one
 * on most CPUs doesn't starve the rest of the system.
 */
void
hptgt_spin(void *arg __unused)
{
	int (*volatile fn)(void) = hptgt_value;

	while (!hptgt_spin_stop) {
		for (uint_t i = 0; i < 1000; i++) {
			int v = fn();

			if (v != 1 && v != 2)
				atomic_inc_64(&hptgt_spin_bad);
			atomic_inc_64(&hptgt_spin_calls);
			drv_usecwait(1);
		}
		delay(1);
	}
	thread_exit();
}

volatile boolean_t hptgt_idle_stop;
volatile boolean_t hptgt_idle_inside;

/*
 * Stands in for idle_cpu(). On an offline CPU it spins, calling nothing,
 * until hptgt_idle_stop is set. Elsewhere it returns at once, and the idle
 * loop looks for work again.
 */
void
hptgt_idle(void)
{
	if ((CPU->cpu_flags & CPU_QUIESCED) == 0)
		return;
	hptgt_idle_inside = B_TRUE;
	while (!hptgt_idle_stop)
		SMT_PAUSE();
	hptgt_idle_inside = B_FALSE;
}

/*
 * Blocks until hptgt_unblock() is called. Not reentrant.
 */
int
hptgt_block(void)
{
	mutex_enter(&hptgt_lock);
	hptgt_inside = B_TRUE;
	cv_broadcast(&hptgt_cv);
	while (!hptgt_release)
		cv_wait(&hptgt_cv, &hptgt_lock);
	hptgt_inside = B_FALSE;
	hptgt_release = B_FALSE;
	cv_broadcast(&hptgt_cv);
	mutex_exit(&hptgt_lock);
	return (1);
}

void
hptgt_wait_blocked(void)
{
	mutex_enter(&hptgt_lock);
	while (!hptgt_inside)
		cv_wait(&hptgt_cv, &hptgt_lock);
	mutex_exit(&hptgt_lock);
}

boolean_t
hptgt_blocked(void)
{
	boolean_t inside;

	mutex_enter(&hptgt_lock);
	inside = hptgt_inside;
	mutex_exit(&hptgt_lock);
	return (inside);
}

void
hptgt_unblock(void)
{
	mutex_enter(&hptgt_lock);
	hptgt_release = B_TRUE;
	cv_broadcast(&hptgt_cv);
	while (hptgt_inside)
		cv_wait(&hptgt_cv, &hptgt_lock);
	mutex_exit(&hptgt_lock);
}

static kmutex_t hptgt_park_lock;
static kcondvar_t hptgt_park_cv;
static boolean_t hptgt_parked, hptgt_park_go;

/*
 * A thread that parks holding a word that looks like a return address (arg),
 * as a thread stopped partway through that code would. It lives here so
 * that it isn't in the patch module.
 */
void
hptgt_park_thread(void *arg)
{
	volatile uintptr_t mark = (uintptr_t)arg;

	mutex_enter(&hptgt_park_lock);
	hptgt_parked = B_TRUE;
	cv_broadcast(&hptgt_park_cv);
	while (!hptgt_park_go)
		cv_wait(&hptgt_park_cv, &hptgt_park_lock);
	hptgt_parked = B_FALSE;
	cv_broadcast(&hptgt_park_cv);
	mutex_exit(&hptgt_park_lock);
	if (mark == 0)
		cmn_err(CE_NOTE, "hptgt_park_thread: no mark");
	thread_exit();
}

/* Call before starting a parking thread. */
void
hptgt_park_arm(void)
{
	mutex_enter(&hptgt_park_lock);
	hptgt_park_go = B_FALSE;
	mutex_exit(&hptgt_park_lock);
}

void
hptgt_park_wait(void)
{
	mutex_enter(&hptgt_park_lock);
	while (!hptgt_parked)
		cv_wait(&hptgt_park_cv, &hptgt_park_lock);
	mutex_exit(&hptgt_park_lock);
}

void
hptgt_park_release(void)
{
	mutex_enter(&hptgt_park_lock);
	hptgt_park_go = B_TRUE;
	cv_broadcast(&hptgt_park_cv);
	mutex_exit(&hptgt_park_lock);
}

static struct modlmisc hptgt_modlmisc = {
	.misc_modops = &mod_miscops,
	.misc_linkinfo = "hotpatch ktest targets"
};

static struct modlinkage hptgt_modlinkage = {
	.ml_rev = MODREV_1,
	.ml_linkage = { &hptgt_modlmisc, NULL }
};

int
_init(void)
{
	int err;

	mutex_init(&hptgt_lock, NULL, MUTEX_DRIVER, NULL);
	cv_init(&hptgt_cv, NULL, CV_DRIVER, NULL);
	if ((err = mod_install(&hptgt_modlinkage)) != 0) {
		cv_destroy(&hptgt_cv);
		mutex_destroy(&hptgt_lock);
	}
	return (err);
}

int
_fini(void)
{
	int err;

	if ((err = mod_remove(&hptgt_modlinkage)) != 0)
		return (err);
	cv_destroy(&hptgt_cv);
	mutex_destroy(&hptgt_lock);
	return (0);
}

int
_info(struct modinfo *modinfop)
{
	return (mod_info(&hptgt_modlinkage, modinfop));
}
