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
 * x86 support for hotpatch: writing the jmp and deciding when it is safe.
 *
 * A patch is applied with every other CPU paused, so each thread is either
 * the caller or switched out with its state saved on its stack, except on
 * CPUs that are offline; see hotpatch_scan_offline(). Every word
 * of each stack between the saved stack pointer and the top is compared
 * against the functions being replaced or, when disabling, the patch
 * module's text. A match means a thread may return into that code and the
 * attempt fails; the caller retries. The scan is conservative: a stale word
 * can make an attempt fail, but a real return address can't be missed the
 * way it can by walking frame pointers. When enabling, an address equal to a
 * function's first byte doesn't count, since a thread there hasn't executed
 * any of it. For a HOTPATCH_F_ENTRY patch only the bytes under the jmp are
 * checked, and the patch module is checked separately while it drains.
 *
 * High-level interrupt handlers still run on paused CPUs, so the text is
 * written while the other CPUs spin in a cross-call at XC_HI_PIL. If any of
 * them was in a handler above LOCK_LEVEL when the cross-call arrived, the
 * attempt fails. NMI handlers can't be excluded and must not be patched.
 */

#include <sys/types.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/thread.h>
#include <sys/cpuvar.h>
#include <sys/cpu.h>
#include <sys/disp.h>
#include <sys/proc.h>
#include <sys/x_call.h>
#include <sys/xc_levels.h>
#include <sys/archsystm.h>
#include <sys/x86_archext.h>
#include <sys/machlock.h>
#include <sys/kobj.h>
#include <sys/sdt.h>
#include <sys/dtrace.h>
#include <sys/kmem.h>
#include <sys/cmn_err.h>
#include <sys/debug.h>
#include <sys/sysmacros.h>

#include "hotpatch_impl.h"

/*
 * Instruction encodings, from the Intel 64 and IA-32 Architectures Software
 * Developer's Manual, volume 2: prefixes in section 2.1.1, opcodes in
 * appendix A.
 */
#define	X86_INSN_MAX		15	/* the longest instruction */
#define	X86_INT3		0xcc
#define	X86_PUSH_RBP		0x55
#define	X86_RET			0xc3
#define	X86_JMP_REL32		0xe9
#define	X86_JMP_REL8		0xeb
#define	X86_TWOBYTE		0x0f
#define	X86_JCC_REL32		0x80	/* 0f 80 to 0f 8f */
#define	X86_JCC_REL8		0x70	/* 70 to 7f */
#define	X86_JCC_MASK		0xf0
#define	X86_LOOPNE		0xe0	/* loopne, loope, loop, jrcxz: rel8 */
#define	X86_JRCXZ		0xe3
#define	X86_GRP5		0xff
#define	X86_GRP5_JMP		4	/* ff /4: jmp through r/m */
#define	X86_GRP5_JMPF		5	/* ff /5: far jmp through memory */
#define	X86_MODRM_REG(b)	(((b) >> 3) & 7)

#define	X86_PFX_ES		0x26
#define	X86_PFX_CS		0x2e	/* or a branch not taken hint */
#define	X86_PFX_SS		0x36
#define	X86_PFX_DS		0x3e	/* or a branch taken hint */
#define	X86_PFX_FS		0x64
#define	X86_PFX_GS		0x65
#define	X86_PFX_OPSIZE		0x66
#define	X86_PFX_ADDRSIZE	0x67
#define	X86_PFX_LOCK		0xf0
#define	X86_PFX_REPNE		0xf2	/* or bnd */
#define	X86_PFX_REP		0xf3
#define	X86_PFX_REX		0x40	/* 40 to 4f */
#define	X86_PFX_REX_MASK	0xf0

CTASSERT(HOTPATCH_JMP_LEN == 1 + sizeof (int32_t));

/* Interrupt levels a CPU may not be inside while text is rewritten. */
#define	HOTPATCH_HIPIL_MASK	\
	((0xffffU & ~((1U << (LOCK_LEVEL + 1)) - 1)) & ~(1U << XC_HI_PIL))

hrtime_t hotpatch_rv_timeout = 100 * NANOSEC / MILLISEC;

/* The timeout an injected HP_INJ_TIMEOUT attempt waits out instead. */
#define	HOTPATCH_RV_INJ_TIMEOUT	(5 * NANOSEC / MILLISEC)

/* How long one attempt may spend reading stacks, and how often it looks. */
hrtime_t hotpatch_scan_timeout = 100 * NANOSEC / MILLISEC;
#define	HOTPATCH_SCAN_CHECK	4096

typedef struct hotpatch_range {
	uintptr_t	hr_lo;
	uintptr_t	hr_hi;
} hotpatch_range_t;

static volatile uint64_t hotpatch_rv_gen;
static volatile uint32_t hotpatch_rv_arrived;
static volatile uint32_t hotpatch_rv_busy;
static volatile uint32_t hotpatch_rv_release;
static volatile uint32_t hotpatch_rv_inside;

static void
hotpatch_serialize(void)
{
	struct cpuid_regs cp = { 0 };

	(void) __cpuid_insn(&cp);
}

int
hotpatch_arch_prepare(hotpatch_site_t *hs)
{
	struct module *mp = hs->hs_mp;
	uintptr_t old = (uintptr_t)hs->hs_old;
	int64_t disp;
	int32_t disp32;

	if (hs->hs_oldsize < HOTPATCH_JMP_LEN)
		return (ENOTSUP);

	disp = (int64_t)(hs->hs_new - (old + HOTPATCH_JMP_LEN));
	if (disp < INT32_MIN || disp > INT32_MAX)
		return (EOVERFLOW);

	/*
	 * SDT probe sites are rewritten when probes are enabled, so none may
	 * share bytes with the jmp.
	 */
	for (sdt_probedesc_t *sdp = mp->sdt_probes; sdp != NULL;
	    sdp = sdp->sdpd_next) {
		if (sdp->sdpd_offset < old + HOTPATCH_JMP_LEN &&
		    sdp->sdpd_offset + HOTPATCH_JMP_LEN > old) {
			return (ENOTSUP);
		}
	}

	disp32 = (int32_t)disp;
	hs->hs_jmp[0] = X86_JMP_REL32;
	bcopy(&disp32, &hs->hs_jmp[1], sizeof (disp32));
	bcopy(hs->hs_old, hs->hs_orig, HOTPATCH_JMP_LEN);

	/*
	 * FBT probes sit on a push %rbp or ret, which may be inside the jmp,
	 * and fbt_patch() only rewrites a byte that still holds the value it
	 * expects. Refuse a jmp that would hold that value, or the int3 FBT
	 * writes, at a possible probe site.
	 */
	for (uint_t i = 0; i < HOTPATCH_JMP_LEN; i++) {
		uint8_t b = hs->hs_orig[i];

		/* An armed probe or a debugger breakpoint. */
		if (b == X86_INT3)
			return (EBUSY);
		if ((b == X86_PUSH_RBP || b == X86_RET) &&
		    (hs->hs_jmp[i] == b || hs->hs_jmp[i] == X86_INT3)) {
			return (ENOTSUP);
		}
	}

	return (0);
}

/*
 * Sort the ranges and merge any that overlap, so a word can be looked up by
 * binary search and the last range ends highest. A range excludes both ends;
 * a range that should include its first byte starts one byte early.
 */
static uint_t
hotpatch_ranges_norm(hotpatch_range_t *r, uint_t n)
{
	uint_t m = 0;

	for (uint_t i = 1; i < n; i++) {
		hotpatch_range_t x = r[i];
		uint_t j = i;

		for (; j > 0 && r[j - 1].hr_lo > x.hr_lo; j--)
			r[j] = r[j - 1];
		r[j] = x;
	}
	for (uint_t i = 0; i < n; i++) {
		if (m != 0 && r[i].hr_lo < r[m - 1].hr_hi)
			r[m - 1].hr_hi = MAX(r[m - 1].hr_hi, r[i].hr_hi);
		else
			r[m++] = r[i];
	}
	return (m);
}

/*
 * Append spans, including their first byte for other threads; the calling
 * thread can't be at one, but may hold a pointer to it.
 */
static uint_t
hotpatch_add_spans(hotpatch_range_t *r, uint_t n, const hotpatch_span_t *sp,
    uint_t nsp, boolean_t first)
{
	for (uint_t i = 0; i < nsp; i++) {
		r[n].hr_lo = sp[i].hsp_start - (first ? 1 : 0);
		r[n].hr_hi = sp[i].hsp_start + sp[i].hsp_size;
		n++;
	}
	return (n);
}

/* A retpoline thunk (__x86_indirect_thunk_*) in unix. */
static boolean_t
hotpatch_is_thunk(uintptr_t addr)
{
	ulong_t off;
	static const char thunk[] = "__x86_indirect_thunk";
	char *name = kobj_getsymname(addr, &off);

	return (name != NULL && off == 0 &&
	    strncmp(name, thunk, sizeof (thunk) - 1) == 0);
}

/*
 * What an instruction does to control flow, for the two checks below. The
 * destination of a jump through a register or memory is unknown, and so is
 * that of a jump with a prefix other than a branch hint or bnd, which isn't
 * decoded.
 */
typedef enum hotpatch_jump {
	HPJ_NONE,
	HPJ_DIRECT,
	HPJ_UNKNOWN
} hotpatch_jump_t;

/*
 * Decode the instruction at p in a function that ends at end. Returns its
 * length, or 0 if it can't be decoded, and the destination of a direct jump.
 */
static uint_t
hotpatch_decode(uintptr_t p, uintptr_t end, hotpatch_jump_t *jumpp,
    uintptr_t *targetp)
{
	/* Zeroes follow the copy, so the decoder never reads beyond it. */
	uint8_t insn[2 * X86_INSN_MAX] = { 0 };
	uint8_t *ip = insn;
	size_t avail = MIN(end - p, X86_INSN_MAX);
	boolean_t odd = B_FALSE;
	int32_t rel32;
	int len;

	*jumpp = HPJ_NONE;
	*targetp = 0;

	bcopy((void *)p, insn, avail);
	if ((len = dtrace_instr_size(insn)) <= 0 || (size_t)len > avail)
		return (0);

	for (; ip < insn + len - 1; ip++) {
		uint8_t b = *ip;

		if (b == X86_PFX_CS || b == X86_PFX_DS ||
		    b == X86_PFX_REPNE || b == X86_PFX_REP) {
			continue;
		}
		if (b == X86_PFX_ES || b == X86_PFX_SS || b == X86_PFX_FS ||
		    b == X86_PFX_GS || b == X86_PFX_OPSIZE ||
		    b == X86_PFX_ADDRSIZE || b == X86_PFX_LOCK ||
		    (b & X86_PFX_REX_MASK) == X86_PFX_REX) {
			odd = B_TRUE;
			continue;
		}
		break;
	}

	if (ip[0] == X86_JMP_REL32 || (ip[0] == X86_TWOBYTE &&
	    (ip[1] & X86_JCC_MASK) == X86_JCC_REL32)) {
		bcopy(insn + len - sizeof (rel32), &rel32, sizeof (rel32));
		*jumpp = odd ? HPJ_UNKNOWN : HPJ_DIRECT;
		*targetp = p + len + rel32;
	} else if (ip[0] == X86_JMP_REL8 ||
	    (ip[0] & X86_JCC_MASK) == X86_JCC_REL8 ||
	    (ip[0] >= X86_LOOPNE && ip[0] <= X86_JRCXZ)) {
		*jumpp = odd ? HPJ_UNKNOWN : HPJ_DIRECT;
		*targetp = p + len + (int8_t)insn[len - 1];
	} else if (ip[0] == X86_GRP5 &&
	    (X86_MODRM_REG(ip[1]) == X86_GRP5_JMP ||
	    X86_MODRM_REG(ip[1]) == X86_GRP5_JMPF)) {
		*jumpp = HPJ_UNKNOWN;
	}
	return (len);
}

/*
 * Whether a replacement only leaves through returns and calls. A jump out of
 * it, such as a tail call, would let a thread run code the patch owns with no
 * return address into the replacement on its stack, and checks that a
 * replacement is idle rely on that address. The only jump allowed out is to
 * a retpoline thunk, which is how this kernel dispatches a switch. It is
 * also how an indirect tail call would look; kernel modules are built with
 * -fno-optimize-sibling-calls, which rules that out.
 */
boolean_t
hotpatch_arch_contained(uintptr_t start, size_t size)
{
	uintptr_t end = start + size;
	uint_t len;

	for (uintptr_t p = start; p < end; p += len) {
		hotpatch_jump_t jump;
		uintptr_t target;

		if ((len = hotpatch_decode(p, end, &jump, &target)) == 0 ||
		    jump == HPJ_UNKNOWN) {
			return (B_FALSE);
		}
		if (jump == HPJ_DIRECT && (target < start || target >= end) &&
		    !hotpatch_is_thunk(target)) {
			return (B_FALSE);
		}
	}
	return (B_TRUE);
}

/*
 * Whether threads can go on running the rest of a function once its first
 * bytes hold a jmp, as HOTPATCH_F_ENTRY has them do: nothing in it may jump
 * to those bytes, other than to the first. A jump whose destination is
 * unknown is assumed to land there. Where a jump through a retpoline thunk
 * lands isn't known here, and is left to the review that qualifies the patch.
 */
boolean_t
hotpatch_arch_entry_ok(uintptr_t start, size_t size)
{
	uintptr_t end = start + size;
	uint_t len;

	for (uintptr_t p = start; p < end; p += len) {
		hotpatch_jump_t jump;
		uintptr_t target;

		if ((len = hotpatch_decode(p, end, &jump, &target)) == 0 ||
		    jump == HPJ_UNKNOWN) {
			return (B_FALSE);
		}
		if (jump == HPJ_DIRECT && target > start &&
		    target < start + HOTPATCH_JMP_LEN) {
			return (B_FALSE);
		}
	}
	return (B_TRUE);
}

static boolean_t
hotpatch_in_range(uintptr_t v, const hotpatch_range_t *r, uint_t n)
{
	uint_t lo = 0, hi = n;

	/* Most stack words aren't kernel text addresses at all. */
	if (n == 0 || v <= r[0].hr_lo || v >= r[n - 1].hr_hi)
		return (B_FALSE);

	/* Find the last range starting below v. */
	while (lo < hi) {
		uint_t mid = lo + (hi - lo) / 2;

		if (r[mid].hr_lo < v)
			lo = mid + 1;
		else
			hi = mid;
	}
	return (lo != 0 && v < r[lo - 1].hr_hi);
}

typedef struct hotpatch_scan {
	const hotpatch_range_t	*hsc_r;		/* for other threads */
	uint_t			hsc_nr;
	const hotpatch_range_t	*hsc_cr;	/* for the calling thread */
	uint_t			hsc_ncr;
	uintptr_t		hsc_floor;
	uint64_t		hsc_words;
	hrtime_t		hsc_deadline;
	boolean_t		hsc_over;	/* out of time */
	uintptr_t		hsc_hit;
} hotpatch_scan_t;

static boolean_t
hotpatch_scan_stack(hotpatch_scan_t *sc, uintptr_t lo, uintptr_t hi,
    const hotpatch_range_t *r, uint_t n)
{
	for (uintptr_t p = P2ROUNDUP(lo, sizeof (uintptr_t));
	    p + sizeof (uintptr_t) <= hi; p += sizeof (uintptr_t)) {
		uintptr_t v = *(uintptr_t *)p;

		if (sc->hsc_words++ % HOTPATCH_SCAN_CHECK == 0 &&
		    gethrtime() > sc->hsc_deadline) {
			sc->hsc_over = B_TRUE;
			return (B_TRUE);
		}
		if (hotpatch_in_range(v, r, n)) {
			sc->hsc_hit = v;
			return (B_TRUE);
		}
	}
	return (B_FALSE);
}

/*
 * Called with all other CPUs paused, so the thread list and every
 * switched-out thread's stack are stable. As in cpu_offline(), the list is
 * walked without pidlock: threads are linked in with preemption disabled,
 * and an unlink interrupted halfway still leaves the forward links valid.
 *
 * A thread whose stack may be swapped out, or which is running on a split
 * stack with older frames elsewhere, can't be checked here, so it counts as
 * busy with no hit. Returns the busy thread, or NULL. A scan that passes
 * hsc_deadline stops as if it had found one, with hsc_over set.
 */
static kthread_t *
hotpatch_scan_threads(hotpatch_scan_t *sc)
{
	kthread_t *t = curthread;

	do {
		uintptr_t base = (uintptr_t)t->t_stkbase;
		uintptr_t top = (uintptr_t)t->t_stk;
		const hotpatch_range_t *r = sc->hsc_r;
		uint_t nr = sc->hsc_nr;
		uintptr_t sp;

		/*
		 * An idle interrupt thread (TS_FREE) starts over at the top
		 * of its stack when it next runs, and a zombie never runs,
		 * so whatever their stacks hold is stale.
		 */
		if (base == 0 || top <= base || t->t_state == TS_FREE ||
		    t->t_state == TS_ZOMB) {
			continue;
		}

		if ((t->t_schedflag & TS_LOAD) == 0 ||
		    (t->t_flag & T_SPLITSTK) != 0) {
			sc->hsc_hit = 0;
			return (t);
		}

		if (t == curthread) {
			if (hotpatch_scan_stack(sc, sc->hsc_floor, top,
			    sc->hsc_cr, sc->hsc_ncr)) {
				return (t);
			}
			continue;
		}

		if (t == t->t_cpu->cpu_thread &&
		    t == t->t_cpu->cpu_pause_thread) {
			/*
			 * pause_cpus() has returned, so this pause thread is
			 * spinning in mach_cpu_pause() at splhigh, and any
			 * frame it has below its saved sp is from cpu_pause()
			 * or mach_cpu_pause(), which can't be patched. Further
			 * down is whatever earlier users of the stack's memory
			 * left there.
			 */
			sp = t->t_sp;
		} else if (t == t->t_cpu->cpu_thread) {
			/* Still running; hotpatch_scan_offline() checks it. */
			continue;
		} else {
			/*
			 * Switched out, which includes idle threads although
			 * they stay TS_ONPROC.
			 */
			if (hotpatch_in_range(t->t_pc, r, nr)) {
				sc->hsc_hit = t->t_pc;
				return (t);
			}
			sp = t->t_sp;
		}

		if (sp < base || sp >= top)
			sp = base;

		if (hotpatch_scan_stack(sc, sp, top, r, nr))
			return (t);
	} while ((t = t->t_next) != curthread);

	return (NULL);
}

/*
 * pause_cpus() skips a CPU that is offline, which goes on running its idle
 * loop. Where it is can only be seen once the cross-call has interrupted it
 * and its registers are on its thread's stack. A thread pinned by an interrupt
 * thread has no saved state to check, so that counts as busy with no hit.
 */
static kthread_t *
hotpatch_scan_offline(hotpatch_scan_t *sc)
{
	const uint_t xc_actv = 1U << XC_HI_PIL;

	for (int c = 0; c < max_ncpus; c++) {
		cpu_t *cp = cpu[c];
		kthread_t *t;

		if (cp == NULL || cp == CPU ||
		    (cp->cpu_flags & CPU_READY) == 0 ||
		    (t = cp->cpu_thread) == cp->cpu_pause_thread) {
			continue;
		}
		/* The upper half counts nested interrupts at one level. */
		if (((uint16_t)cp->cpu_intr_actv & ~xc_actv) != 0) {
			sc->hsc_hit = 0;
			return (t);
		}
		if (hotpatch_scan_stack(sc, (uintptr_t)t->t_stkbase,
		    (uintptr_t)t->t_stk, sc->hsc_r, sc->hsc_nr)) {
			return (t);
		}
	}
	return (NULL);
}

static kthread_t *
hotpatch_scan_all(hotpatch_scan_t *sc, int *errp)
{
	kthread_t *t = hotpatch_scan_threads(sc);

	*errp = sc->hsc_over ? E2BIG : 0;
	return (sc->hsc_over ? NULL : t);
}

/*
 * A CPU can arrive after its attempt timed out. hotpatch_rv_inside lets the
 * next attempt see it: the master bumps the generation before checking
 * inside, and a CPU increments inside before reading the generation, so a
 * straggler either sees the new generation and leaves or is seen.
 */
static int
hotpatch_rv_cpu(xc_arg_t gen, xc_arg_t inject, xc_arg_t a3 __unused)
{
	atomic_inc_32(&hotpatch_rv_inside);
	if ((uint64_t)gen == hotpatch_rv_gen) {
		if ((CPU->cpu_intr_actv & HOTPATCH_HIPIL_MASK) != 0 ||
		    (inject & HP_INJ_PIL) != 0) {
			atomic_inc_32(&hotpatch_rv_busy);
		}
		atomic_inc_32(&hotpatch_rv_arrived);

		while (hotpatch_rv_release == 0 &&
		    (uint64_t)gen == hotpatch_rv_gen) {
			SMT_PAUSE();
		}

		hotpatch_serialize();
	}
	atomic_dec_32(&hotpatch_rv_inside);
	return (0);
}

static boolean_t
hotpatch_text_matches(const hotpatch_t *hp, boolean_t enable)
{
	if (hotpatch_injected(hp, HP_INJ_STALE) != 0)
		return (B_FALSE);
	for (uint_t i = 0; i < hp->hp_nsites; i++) {
		const hotpatch_site_t *hs = &hp->hp_sites[i];
		const uint8_t *want = enable ? hs->hs_orig : hs->hs_jmp;

		if (bcmp(hs->hs_old, want, HOTPATCH_JMP_LEN) != 0)
			return (B_FALSE);
	}
	return (B_TRUE);
}

/*
 * Bring every other CPU into hotpatch_rv_cpu(), check that none was in a
 * high-level interrupt handler and that no offline one is in the code sc looks
 * for, write the text if op writes, and let them go. Called with CPUs paused. A
 * drain or settle writes nothing but needs the same checks: handler frames are
 * on the interrupt stack, which the scan can't see. A thread found busy is
 * returned in *tp.
 *
 * xc_call_nowait() returns once every CPU has taken the cross-call, however
 * long that takes. The timeout only covers the CPUs then reaching
 * hotpatch_rv_cpu().
 */
static int
hotpatch_rendezvous(hotpatch_t *hp, hotpatch_op_t op, hotpatch_scan_t *sc,
    kthread_t **tp)
{
	boolean_t enable = (op == HOTPATCH_ENABLE);
	boolean_t write = (op == HOTPATCH_ENABLE || op == HOTPATCH_DISABLE);
	uint_t inject = hotpatch_injected(hp, HP_INJ_PIL | HP_INJ_TIMEOUT);
	hrtime_t timeout = (inject & HP_INJ_TIMEOUT) != 0 ?
	    HOTPATCH_RV_INJ_TIMEOUT : hotpatch_rv_timeout;
	cpuset_t set;
	uint64_t gen;
	uint32_t expected = 0;
	hrtime_t deadline;
	ulong_t iflag;
	int err = 0;

	CPUSET_ALL_BUT(set, CPU->cpu_id);
	for (int c = 0; c < max_ncpus; c++) {
		if (c != CPU->cpu_id && cpu[c] != NULL &&
		    (cpu[c]->cpu_flags & CPU_READY) != 0) {
			expected++;
		}
	}

	gen = atomic_inc_64_nv(&hotpatch_rv_gen);
	if (hotpatch_rv_inside != 0)
		return (EAGAIN);
	hotpatch_rv_arrived = 0;
	hotpatch_rv_busy = 0;
	hotpatch_rv_release = 0;
	membar_producer();

	/*
	 * Once a CPU is spinning in hotpatch_rv_cpu() it can't answer another
	 * cross-call, so this CPU must not take an interrupt whose handler
	 * might send one until the others are released.
	 */
	iflag = intr_clear();
	xc_call_nowait((xc_arg_t)gen, (xc_arg_t)inject, 0, CPUSET2BV(set),
	    hotpatch_rv_cpu);

	deadline = gethrtime() + timeout;
	while (hotpatch_rv_arrived < expected ||
	    (inject & HP_INJ_TIMEOUT) != 0) {
		if (gethrtime() > deadline) {
			err = ETIME;
			break;
		}
		SMT_PAUSE();
	}

	if (err == 0 && hotpatch_rv_busy != 0)
		err = EAGAIN;
	if (err == 0 && (*tp = hotpatch_scan_offline(sc)) != NULL)
		err = sc->hsc_over ? E2BIG : EBUSY;
	/* The patch may have reported since the caller looked. */
	if (err == 0 && op == HOTPATCH_DISABLE && hotpatch_held_off(hp))
		err = ECANCELED;
	if (err == 0 && write && !hotpatch_text_matches(hp, enable))
		err = ESTALE;
	if (err == 0 && write) {
		for (uint_t i = 0; i < hp->hp_nsites; i++) {
			hotpatch_site_t *hs = &hp->hp_sites[i];

			bcopy(enable ? hs->hs_jmp : hs->hs_orig, hs->hs_old,
			    HOTPATCH_JMP_LEN);
		}
		hotpatch_serialize();
	}
	membar_producer();
	hotpatch_rv_release = 1;
	intr_restore(iflag);

	return (err);
}

/*
 * The code that must be idle for op, for other threads (r) and for the
 * calling thread (cr), which is never at the first byte of what it checks.
 *
 * Enabling needs the whole old body of a HOTPATCH_F_IDLE function idle, but
 * only the jmp bytes of a HOTPATCH_F_ENTRY one, and the quiesce functions
 * from their first byte, since they aren't redirected.
 * Settling, for an enabled patch, needs the old bodies of its ENTRY
 * functions idle. Disabling a patch of IDLE functions lets its module be
 * unloaded at once, so no other thread may be anywhere in the module's text,
 * including at the start of a replacement or in a function one tail-called;
 * the caller may be in the module, so it is checked against the replacements
 * only. Disabling a patch with ENTRY functions needs the replacements of its
 * IDLE functions idle, from their first byte, since a thread there has
 * already left the old code, and the jmp bytes of the others; the patch then
 * drains, which needs the whole module idle as above.
 */
static boolean_t
hotpatch_whole_text(const hotpatch_t *hp, hotpatch_op_t op)
{
	return (op == HOTPATCH_DRAIN ||
	    (op == HOTPATCH_DISABLE && (hp->hp_flags & HP_ENTRY) == 0));
}

static void
hotpatch_ranges(const hotpatch_t *hp, hotpatch_op_t op, hotpatch_range_t *r,
    uint_t *nrp, hotpatch_range_t *cr, uint_t *ncrp)
{
	struct module *mp = hp->hp_ctl->mod_mp;
	uint_t nr = 0, ncr = 0;

	if (hotpatch_whole_text(hp, op)) {
		r[nr].hr_lo = (uintptr_t)mp->text - 1;
		r[nr++].hr_hi = (uintptr_t)mp->text + mp->text_size;
		for (uint_t i = 0; i < hp->hp_nsites; i++) {
			const hotpatch_site_t *hs = &hp->hp_sites[i];

			cr[ncr].hr_lo = hs->hs_new;
			cr[ncr++].hr_hi = hs->hs_new + hs->hs_newsize;
		}
		*nrp = nr;
		*ncrp = ncr;
		return;
	}

	for (uint_t i = 0; i < hp->hp_nsites; i++) {
		const hotpatch_site_t *hs = &hp->hp_sites[i];
		boolean_t entry = (hs->hs_flags & HOTPATCH_F_ENTRY) != 0;
		uintptr_t old = (uintptr_t)hs->hs_old;
		uintptr_t new = hs->hs_new;
		uintptr_t lo, hi, clo;

		if (op == HOTPATCH_ENABLE) {
			lo = clo = old;
			hi = old + (entry ? HOTPATCH_JMP_LEN : hs->hs_oldsize);
		} else if (op == HOTPATCH_SETTLE) {
			if (!entry)
				continue;
			lo = clo = old;
			hi = old + hs->hs_oldsize;
		} else if (entry) {
			lo = clo = old;
			hi = old + HOTPATCH_JMP_LEN;
		} else {
			lo = new - 1;
			clo = new;
			hi = new + hs->hs_newsize;
		}
		r[nr].hr_lo = lo;
		r[nr++].hr_hi = hi;
		cr[ncr].hr_lo = clo;
		cr[ncr++].hr_hi = hi;
	}
	if (op == HOTPATCH_ENABLE) {
		for (uint_t i = 0; i < hp->hp_nquiesce; i++) {
			const hotpatch_quiesce_fn_t *hq = &hp->hp_quiesce[i];

			r[nr].hr_lo = hq->hq_start - 1;
			cr[ncr].hr_lo = hq->hq_start;
			r[nr++].hr_hi = cr[ncr++].hr_hi = hq->hq_start +
			    hq->hq_size;
		}
	}
	*nrp = nr;
	*ncrp = ncr;
}

/*
 * One attempt to switch every site of hp to or from its replacement, or for
 * HOTPATCH_DRAIN to check that no thread is left in the patch module. EBUSY,
 * EAGAIN and ETIME mean a retry may succeed. stkfloor is the frame address of
 * the public entry point: the calling thread's stack is checked from there
 * up, which skips hotpatch's own frames.
 */
int
hotpatch_arch_swap(hotpatch_t *hp, hotpatch_op_t op, uintptr_t stkfloor)
{
	hotpatch_stats_t *st = &hp->hp_stats;
	uint_t ns = hp->hp_nsites;
	uint_t nq = hp->hp_nquiesce;
	size_t rsz = (ns + nq + 1 + HOTPATCH_FBT_SPANS) *
	    sizeof (hotpatch_range_t);
	hotpatch_span_t fbt[HOTPATCH_FBT_SPANS];
	uint_t nfbt = hotpatch_fbt_spans(fbt);
	size_t crsz = rsz;
	hotpatch_range_t *r, *cr;
	hotpatch_scan_t sc;
	uint_t nr, ncr;
	hrtime_t begin, paused, scanned, written, resumed;
	kthread_t *t = NULL;
	boolean_t qok;
	int err, qi, serr = 0;

	ASSERT3P(hotpatch_op_owner, ==, curthread);
	ASSERT(MUTEX_NOT_HELD(&hotpatch_lock));

	r = kmem_alloc(rsz, KM_SLEEP);
	cr = kmem_alloc(crsz, KM_SLEEP);
	hotpatch_ranges(hp, op, r, &nr, cr, &ncr);
	nr = hotpatch_add_spans(r, nr, fbt, nfbt, B_TRUE);
	nr = hotpatch_ranges_norm(r, nr);
	ncr = hotpatch_add_spans(cr, ncr, fbt, nfbt, B_FALSE);
	ncr = hotpatch_ranges_norm(cr, ncr);
	bzero(&sc, sizeof (sc));
	sc.hsc_r = r;
	sc.hsc_nr = nr;
	sc.hsc_cr = cr;
	sc.hsc_ncr = ncr;
	sc.hsc_floor = stkfloor;

	/*
	 * pidlock can't be held across pause_cpus(): thread_exit() disables
	 * preemption before taking it, so a CPU spinning for it would never
	 * pause.
	 */
	mutex_enter(&cpu_lock);
	if (hp->hp_nquals != 0 && hotpatch_qual_match(hp, B_FALSE) < 0) {
		mutex_exit(&cpu_lock);
		kmem_free(r, rsz);
		kmem_free(cr, crsz);
		cmn_err(CE_WARN, "hotpatch: %s: the machine-check modules "
		    "aren't any it was qualified with", hp->hp_name);
		return (ENOTSUP);
	}
	begin = gethrtime();
	pause_cpus(NULL, NULL);
	paused = gethrtime();

	/* Before the scan, so a refusal doesn't depend on the stacks. */
	qi = (hp->hp_nquals != 0) ? hotpatch_qual_match(hp, B_TRUE) : -1;
	qok = (hp->hp_nquals == 0 || qi >= 0);
	sc.hsc_deadline = hotpatch_injected(hp, HP_INJ_BUDGET) != 0 ? 0 :
	    paused + hotpatch_scan_timeout;
	t = qok ? hotpatch_scan_all(&sc, &serr) : NULL;
	scanned = gethrtime();
	if (!qok)
		err = serr = ENOTSUP;
	else if (serr != 0)
		err = serr;
	else if (t != NULL)
		err = EBUSY;
	else
		err = hotpatch_rendezvous(hp, op, &sc, &t);
	written = gethrtime();

	/* Keep the last sample from including time spent preempted. */
	kpreempt_disable();
	start_cpus();
	resumed = gethrtime();
	kpreempt_enable();
	mutex_exit(&cpu_lock);

	kmem_free(r, rsz);
	kmem_free(cr, crsz);

	mutex_enter(&hotpatch_lock);
	st->hpst_attempts++;
	if (err == EBUSY)
		st->hpst_refused++;
	st->hpst_words = sc.hsc_words;
	st->hpst_acquire = paused - begin;
	st->hpst_scan = scanned - paused;
	st->hpst_rendezvous = written - scanned;
	st->hpst_release = resumed - written;
	st->hpst_pause = resumed - begin;
	st->hpst_pause_max = MAX(st->hpst_pause_max, st->hpst_pause);
	if (err == 0 && qi >= 0)
		hp->hp_qmatch = qi + 1;
	mutex_exit(&hotpatch_lock);

	if (!qok) {
		cmn_err(CE_WARN, "hotpatch: %s: the NMI handlers and "
		    "machine-check modules don't match any profile it was "
		    "qualified with", hp->hp_name);
	} else if (sc.hsc_over) {
		cmn_err(CE_CONT, "?hotpatch: %s: ran out of time checking "
		    "stacks, after %lu words\n", hp->hp_name, sc.hsc_words);
	} else if (t != NULL && sc.hsc_hit == 0) {
		cmn_err(CE_CONT, "?hotpatch: %s: thread %p has a stack that "
		    "can't be checked\n", hp->hp_name, (void *)t);
	} else if (t != NULL) {
		ulong_t off;
		char *sym = kobj_getsymname(sc.hsc_hit, &off);

		cmn_err(CE_CONT, "?hotpatch: %s: thread %p is in %s+0x%lx\n",
		    hp->hp_name, (void *)t, sym != NULL ? sym : "?", off);
	}

	return (err);
}
