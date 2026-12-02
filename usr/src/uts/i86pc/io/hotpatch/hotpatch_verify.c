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
 * Checking that the code a patch replaces is the code it was built for.
 *
 * Each target's record (see sys/hotpatch.h) gives its bytes in the module
 * file and every place krtld changed them while loading it. The live bytes
 * are copied with cpu_lock held, which DTrace takes to arm or disarm a probe,
 * so the copy is coherent; then every relocated field is recomputed from the
 * running symbols the way krtld computed it, every rewritten call is compared
 * with krtld's replacement, and every other byte must equal the file's. An
 * armed probe or a breakpoint shows up as a difference and is refused.
 */

#include <sys/types.h>
#include <sys/errno.h>
#include <sys/kobj.h>
#include <sys/kmem.h>
#include <sys/cpuvar.h>
#include <sys/cmn_err.h>
#include <sys/debug.h>
#include <sys/utsname.h>
#include <sys/x86_archext.h>
#include <sys/hotpatch.h>

#include "hotpatch_impl.h"

#define	X86_NOP		0x90
#define	X86_RET		0xc3
#define	X86_JMP_REL32	0xe9
#define	X86_CALL_LEN	5	/* call rel32, which krtld rewrites */

/*
 * Patches without records, a platform and a qualification profile are
 * refused when set. Test systems clear it to run the ktest fixtures.
 */
uint_t hotpatch_require_records = 1;

static const uint8_t hotpatch_clac[] = { 0x0f, 0x01, 0xca };
static const uint8_t hotpatch_stac[] = { 0x0f, 0x01, 0xcb };

CTASSERT(sizeof (hotpatch_clac) == sizeof (hotpatch_stac));
CTASSERT(sizeof (hotpatch_clac) <= X86_CALL_LEN);

/*
 * The bytes an entry covers, from its start; 0 for an unknown type. The
 * relocation types and their field sizes are those of the System V ABI,
 * AMD64 supplement, section 4.4.
 */
static uint_t
hotpatch_entry_len(uint32_t type)
{
	switch (type) {
	case HOTPATCH_X_SDT:
	case HOTPATCH_X_SMAP_ENABLE:
	case HOTPATCH_X_SMAP_DISABLE:
		return (X86_CALL_LEN);
	case R_AMD64_64:
		return (sizeof (uint64_t));
	case R_AMD64_PC32:
	case R_AMD64_PLT32:
	case R_AMD64_32:
	case R_AMD64_32S:
		return (sizeof (uint32_t));
	default:
		return (0);
	}
}

/*
 * Fill want[] with what krtld left in the bytes entry r covers, and return
 * how many bytes that is, or 0 if it can't be worked out. The caller has
 * checked that they lie inside the record.
 */
static uint_t
hotpatch_expect(const hotpatch_site_t *hs, const hotpatch_record_t *rec,
    const hotpatch_reloc_t *r, uint8_t *want)
{
	boolean_t pcrel = (r->hpr_type == R_AMD64_PC32 ||
	    r->hpr_type == R_AMD64_PLT32);
	uint64_t field = 0, v;
	uint_t len = hotpatch_entry_len(r->hpr_type);
	uintptr_t s;
	Sym *sp;

	switch (r->hpr_type) {
	case HOTPATCH_X_SDT:
		/* sdt_reloc_resolve(): a tail call becomes nops and a ret. */
		(void) memset(want, X86_NOP, X86_CALL_LEN);
		if (rec->hrc_bytes[r->hpr_off - 1] == X86_JMP_REL32)
			want[X86_CALL_LEN - 1] = X86_RET;
		return (X86_CALL_LEN);
	case HOTPATCH_X_SMAP_ENABLE:
	case HOTPATCH_X_SMAP_DISABLE:
		/* smap_reloc_resolve(), then hotinline_smap() on SMAP CPUs. */
		(void) memset(want, X86_NOP, X86_CALL_LEN);
		if (is_x86_feature(x86_featureset, X86FSET_SMAP)) {
			bcopy(r->hpr_type == HOTPATCH_X_SMAP_ENABLE ?
			    hotpatch_clac : hotpatch_stac, want,
			    sizeof (hotpatch_clac));
		}
		return (X86_CALL_LEN);
	default:
		if (len == 0)
			return (0);
		break;
	}

	if ((r->hpr_flags & HOTPATCH_RF_EXTERN) != 0) {
		/* kobj_lookup_all() doesn't modify the name. */
		sp = kobj_lookup_all(hs->hs_mp, (char *)r->hpr_sym, 0);
		if (sp == NULL)
			return (0);
		s = sp->st_value;
	} else if (r->hpr_sym[0] == '\0') {
		s = 0;
	} else if (hotpatch_sym_lookup(hs->hs_mp, r->hpr_sym, r->hpr_sympos,
	    HOTPATCH_SYM_ANY, &sp) != 0) {
		return (0);
	} else {
		s = sp->st_value;
	}

	/*
	 * do_relocate() and do_reloc_krtld(): the field plus S + A [- P], with
	 * the range checks they make, and for PLT32 the one they make for
	 * PC32, so that a record can't pass by differing from the real
	 * contribution in bits the field doesn't keep.
	 */
	v = s + r->hpr_delta + r->hpr_addend;
	if (pcrel)
		v -= (uintptr_t)hs->hs_old + r->hpr_off;
	if (r->hpr_type == R_AMD64_32 && (v >> 32) != 0)
		return (0);
	if ((r->hpr_type == R_AMD64_32S || pcrel) &&
	    (v >> 31) != 0 && (v >> 31) != (UINT64_MAX >> 31)) {
		return (0);
	}
	bcopy(rec->hrc_bytes + r->hpr_off, &field, len);
	field += v;
	bcopy(&field, want, len);
	return (len);
}

/*
 * Compare the live bytes with what the record says krtld left there. Returns
 * ENOTSUP with the offset of the first byte that differs in *offp, or EINVAL
 * for a record that doesn't make sense.
 */
static int
hotpatch_compare(const hotpatch_site_t *hs, const hotpatch_record_t *rec,
    const uint8_t *live, boolean_t *covered, size_t *offp)
{
	size_t size = rec->hrc_size;

	for (uint_t i = 0; i < rec->hrc_nrelocs; i++) {
		const hotpatch_reloc_t *r = &rec->hrc_relocs[i];
		boolean_t call = (r->hpr_type >= HOTPATCH_X_SDT);
		size_t start = call ? (size_t)r->hpr_off - 1 : r->hpr_off;
		uint8_t want[sizeof (uint64_t)];
		uint_t len;

		len = hotpatch_entry_len(r->hpr_type);
		if (r->hpr_sym == NULL || len == 0 ||
		    (call && r->hpr_off == 0) || start >= size ||
		    len > size - start ||
		    hotpatch_expect(hs, rec, r, want) != len) {
			return (EINVAL);
		}
		for (uint_t j = 0; j < len; j++) {
			if (covered[start + j])
				return (EINVAL);
			covered[start + j] = B_TRUE;
			if (live[start + j] != want[j]) {
				*offp = start + j;
				return (ENOTSUP);
			}
		}
	}
	for (size_t i = 0; i < size; i++) {
		if (!covered[i] && live[i] != rec->hrc_bytes[i]) {
			*offp = i;
			return (ENOTSUP);
		}
	}
	return (0);
}

static int
hotpatch_verify_site(const hotpatch_t *hp, const hotpatch_site_t *hs,
    const hotpatch_record_t *rec)
{
	size_t size = hs->hs_oldsize;
	size_t off = 0;
	boolean_t *covered;
	uint8_t *live;
	int err;

	if (rec->hrc_size != size || rec->hrc_bytes == NULL ||
	    (rec->hrc_nrelocs != 0 && rec->hrc_relocs == NULL)) {
		return (EINVAL);
	}

	live = kmem_alloc(size, KM_SLEEP);
	covered = kmem_zalloc(size * sizeof (*covered), KM_SLEEP);

	mutex_enter(&cpu_lock);
	bcopy(hs->hs_old, live, size);
	mutex_exit(&cpu_lock);

	err = hotpatch_compare(hs, rec, live, covered, &off);
	/* The jmp will be written over the bytes saved in hs_orig. */
	if (err == 0 && bcmp(live, hs->hs_orig, HOTPATCH_JMP_LEN) != 0)
		err = ENOTSUP;

	kmem_free(live, size);
	kmem_free(covered, size * sizeof (*covered));

	if (err == ENOTSUP) {
		cmn_err(CE_WARN, "hotpatch: %s: %s`%s differs from the code "
		    "the patch was built for at +0x%lx", hp->hp_name,
		    hs->hs_module, hs->hs_name, off);
	} else if (err != 0) {
		cmn_err(CE_WARN, "hotpatch: %s: the record for %s`%s can't be "
		    "used", hp->hp_name, hs->hs_module, hs->hs_name);
	}
	return (err);
}

/*
 * Check the platform and every target against its record. A patch with
 * records needs one for each target and none for anything else.
 */
int
hotpatch_verify(hotpatch_t *hp, const hotpatch_desc_t *desc)
{
	int err;

	if (desc->hpd_platform != NULL &&
	    strcmp(desc->hpd_platform, utsname.version) != 0) {
		cmn_err(CE_WARN, "hotpatch: %s: built for %s, not %s",
		    hp->hp_name, desc->hpd_platform, utsname.version);
		return (ENOTSUP);
	}

	if ((hotpatch_require_records != 0 ||
	    hotpatch_injected(hp, HP_INJ_REQUIRE) != 0) &&
	    (desc->hpd_nrecords == 0 || desc->hpd_platform == NULL ||
	    desc->hpd_nquals == 0)) {
		cmn_err(CE_WARN, "hotpatch: %s: isn't qualified with records "
		    "for this platform", hp->hp_name);
		return (ENOTSUP);
	}
	if (desc->hpd_nrecords == 0)
		return (0);
	if (desc->hpd_nrecords != hp->hp_nsites)
		return (EINVAL);

	for (uint_t i = 0; i < hp->hp_nsites; i++) {
		const hotpatch_site_t *hs = &hp->hp_sites[i];
		const hotpatch_record_t *rec = NULL;

		for (uint_t j = 0; j < desc->hpd_nrecords; j++) {
			const hotpatch_record_t *r = &desc->hpd_records[j];

			if (r->hrc_module != NULL && r->hrc_name != NULL &&
			    strcmp(r->hrc_module, hs->hs_module) == 0 &&
			    strcmp(r->hrc_name, hs->hs_name) == 0 &&
			    r->hrc_sympos == hs->hs_sympos) {
				if (rec != NULL)
					return (EINVAL);
				rec = r;
			}
		}
		if (rec == NULL)
			return (EINVAL);
		if ((err = hotpatch_verify_site(hp, hs, rec)) != 0)
			return (err);
	}
	return (0);
}
