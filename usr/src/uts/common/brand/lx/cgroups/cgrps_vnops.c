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
 * Copyright 2016 Joyent, Inc.
 * Copyright 2026 Edgecast Cloud LLC.
 */

#include <sys/types.h>
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/sysmacros.h>
#include <sys/user.h>
#include <sys/time.h>
#include <sys/vfs.h>
#include <sys/vfs_opreg.h>
#include <sys/vnode.h>
#include <sys/file.h>
#include <sys/fcntl.h>
#include <sys/flock.h>
#include <sys/kmem.h>
#include <sys/uio.h>
#include <sys/errno.h>
#include <sys/stat.h>
#include <sys/cred.h>
#include <sys/dirent.h>
#include <sys/pathname.h>
#include <vm/seg_vn.h>
#include <sys/cmn_err.h>
#include <sys/buf.h>
#include <sys/vm.h>
#include <sys/prsystm.h>
#include <sys/policy.h>
#include <fs/fs_subr.h>
#include <sys/sdt.h>
#include <sys/ddi.h>
#include <sys/sunddi.h>
#include <sys/brand.h>
#include <sys/lx_brand.h>

#include "cgrps.h"

typedef enum cgrp_wr_type {
	CG_WR_PROCS = 1,
	CG_WR_TASKS
} cgrp_wr_type_t;

/* ARGSUSED1 */
static int
cgrp_open(struct vnode **vpp, int flag, struct cred *cred, caller_context_t *ct)
{
	/*
	 * swapon to a cgrp file is not supported so access is denied on open
	 * if VISSWAP is set.
	 */
	if ((*vpp)->v_flag & VISSWAP)
		return (EINVAL);

	return (0);
}

/* ARGSUSED1 */
static int
cgrp_close(struct vnode *vp, int flag, int count, offset_t offset,
    struct cred *cred, caller_context_t *ct)
{
	cleanlocks(vp, ttoproc(curthread)->p_pid, 0);
	cleanshares(vp, ttoproc(curthread)->p_pid);
	return (0);
}

/*
 * Lookup proc or task based on pid and typ. 'cr' are the credentials the file
 * being written was opened with.
 */
static proc_t *
cgrp_p_for_wr(pid_t pid, cgrp_wr_type_t typ, cred_t *cr)
{
	int i;
	zoneid_t zoneid = curproc->p_zone->zone_id;
	pid_t schedpid = curproc->p_zone->zone_zsched->p_pid;
	proc_t *pp;

	ASSERT(MUTEX_HELD(&pidlock));

	/* getting a proc from a pid is easy */
	if (typ == CG_WR_PROCS && (pp = prfind(pid)) != NULL)
		return (pp);

	/*
	 * We have to scan all of the process entries to find the proc
	 * containing this task. We also do this for a cgroup.procs write of
	 * an ID which is not a process ID, since Linux then moves the whole
	 * process containing that thread. (Thread IDs are allocated from the
	 * same space as process IDs, so this can't find another process.)
	 */
	mutex_exit(&pidlock);
	for (i = 1; i < v.v_proc; i++) {
		proc_t *p;
		kthread_t *t;

		mutex_enter(&pidlock);
		/*
		 * Skip indices for which there is no pid_entry, PIDs for
		 * which there is no corresponding process, system processes,
		 * a PID of 0, the pid for our zsched process, anything the
		 * security policy doesn't allow us to look at, its not an
		 * lx-branded process and processes that are not in the zone.
		 */
		if ((p = pid_entry(i)) == NULL ||
		    p->p_stat == SIDL ||
		    (p->p_flag & SSYS) != 0 ||
		    p->p_pid == 0 ||
		    p->p_pid == schedpid ||
		    secpolicy_basic_procinfo(cr, p, curproc) != 0 ||
		    p->p_brand != &lx_brand ||
		    p->p_zone->zone_id != zoneid) {
			mutex_exit(&pidlock);
			continue;
		}

		mutex_enter(&p->p_lock);
		if ((t = p->p_tlist) == NULL) {
			/* no threads, skip it */
			mutex_exit(&p->p_lock);
			mutex_exit(&pidlock);
			continue;
		}

		/*
		 * Check all threads in this proc.
		 */
		do {
			lx_lwp_data_t *plwpd = ttolxlwp(t);
			if (plwpd != NULL && plwpd->br_pid == pid) {
				mutex_exit(&p->p_lock);
				return (p);
			}

			t = t->t_forw;
		} while (t != p->p_tlist);

		mutex_exit(&p->p_lock);
		mutex_exit(&pidlock);
	}

	mutex_enter(&pidlock);
	return (NULL);
}

/*
 * Move a thread from one cgroup to another. If the old cgroup is empty
 * we queue up an agent event. We return true in that case since we've
 * dropped the locks and the caller needs to reacquire them.
 */
static boolean_t
cgrp_thr_move(cgrp_mnt_t *cgm, lx_lwp_data_t *plwpd, cgrp_node_t *ncn,
    uint_t cg_id, proc_t *p)
{
	cgrp_node_t *ocn;

	ASSERT(MUTEX_HELD(&cgm->cg_contents));
	ASSERT(MUTEX_HELD(&p->p_lock));

	ocn = cgrp_cg_lwp_lookup(cgm, plwpd->br_cgroupid);

	ASSERT(ocn == cgm->cg_rootnode || ocn->cgn_task_cnt > 0);
	/*
	 * Add to the new cgroup first so that the populated state of common
	 * ancestors does not flap in cgroup v2.
	 */
	cgrp_task_adjust(cgm, ncn, 1);
	cgrp_task_adjust(cgm, ocn, -1);
	plwpd->br_cgroupid = cg_id;

	if (!CG_IS_V2(cgm) && ocn != cgm->cg_rootnode &&
	    ocn->cgn_task_cnt == 0 && ocn->cgn_dirents == N_DIRENTS(cgm) &&
	    ocn->cgn_notify == 1) {
		/*
		 * We want to drop p_lock before queuing the event since
		 * that might sleep. Dropping p_lock might cause the caller to
		 * have to restart the move process from the beginning.
		 */
		mutex_exit(&p->p_lock);
		cgrp_rel_agent_event(cgm, ocn, B_FALSE);
		ASSERT(MUTEX_NOT_HELD(&cgm->cg_contents));
		return (B_TRUE);
	}

	return (B_FALSE);
}

/*
 * Return the ID of the cgroup that the pseudo file 'cn' belongs to. The
 * cgroup's state lives on the containing directory. When the cgroup is
 * removed, cgrp_dirdelete() clears cgn_parent on its pseudo files, since a
 * file which is still open does not keep the directory node around. Like
 * Linux, we return ENODEV for any access to a file of a removed cgroup.
 */
static int
cgrp_parent_id(cgrp_mnt_t *cgm, cgrp_node_t *cn, uint_t *idp)
{
	int error = 0;

	mutex_enter(&cgm->cg_contents);
	if (cn->cgn_parent == NULL)
		error = ENODEV;
	else
		*idp = cn->cgn_parent->cgn_id;
	mutex_exit(&cgm->cg_contents);

	return (error);
}

/*
 * Return the parent cgroup of 'cn', or NULL for the top-level cgroup.
 */
static cgrp_node_t *
cgrp_cg_parent(cgrp_mnt_t *cgm, cgrp_node_t *cn)
{
	return (cn == cgm->cg_rootnode ? NULL : cn->cgn_parent);
}

/*
 * cgroup v2 delegation containment: to move a process from cgroup 'src_id'
 * to cgroup 'dst_id', the writer must also have write access to the
 * cgroup.procs file of the nearest common ancestor of the two cgroups (write
 * access to the destination's cgroup.procs was checked when it was opened).
 * As on Linux, 'cr' are the credentials the file was opened with.
 */
static int
cgrp_procs_ancestor_access(cgrp_mnt_t *cgm, uint_t src_id, uint_t dst_id,
    cred_t *cr)
{
	cgrp_node_t *src, *dst, *anc, *cn;
	cgrp_dirent_t *cdp;
	int error;

	mutex_enter(&cgm->cg_contents);
	if ((dst = cgrp_cg_hash_lookup(cgm, dst_id)) == NULL) {
		mutex_exit(&cgm->cg_contents);
		return (ENODEV);
	}
	src = cgrp_cg_lwp_lookup(cgm, src_id);

	anc = cgm->cg_rootnode;
	for (cn = src; cn != NULL; cn = cgrp_cg_parent(cgm, cn)) {
		cgrp_node_t *dn;

		for (dn = dst; dn != NULL && dn != cn;
		    dn = cgrp_cg_parent(cgm, dn))
			;
		if (dn != NULL) {
			anc = cn;
			break;
		}
	}

	error = ENOENT;
	for (cdp = anc->cgn_dir; cdp != NULL; cdp = cdp->cgd_next) {
		if (cdp->cgd_cgrp_node->cgn_type == CG_PROCS) {
			error = cgrp_taccess(cdp->cgd_cgrp_node, VWRITE, cr);
			break;
		}
	}
	mutex_exit(&cgm->cg_contents);

	return (error);
}

/*
 * Assign either all of the threads, or a single thread, for the specified pid
 * to the new cgroup. Controlled by the typ argument.
 */
static int
cgrp_proc_set_id(cgrp_mnt_t *cgm, uint_t cg_id, pid_t pid, cgrp_wr_type_t typ,
    cred_t *cr)
{
	proc_t *p;
	kthread_t *t;
	int error;
	cgrp_node_t *ncn;
	boolean_t checked = B_FALSE;
	uint_t checked_id = 0;

	if (pid == 1) {
		pid = curproc->p_zone->zone_proc_initpid;
	} else if (pid == 0) {
		/* Linux interprets 0 as the writing process or thread */
		if (typ == CG_WR_PROCS) {
			pid = curproc->p_pid;
		} else {
			lx_lwp_data_t *lwpd = ttolxlwp(curthread);

			if (lwpd == NULL)
				return (ESRCH);
			pid = lwpd->br_pid;
		}
	}

	/*
	 * Move one or all threads to this cgroup.
	 */
	if (typ == CG_WR_TASKS) {
		error = ESRCH;
	} else {
		error = 0;
	}

restart:
	mutex_enter(&pidlock);

	p = cgrp_p_for_wr(pid, typ, cr);
	if (p == NULL) {
		mutex_exit(&pidlock);
		return (ESRCH);
	}

	/*
	 * Fail writes for pids for which there is no corresponding process,
	 * system processes, a pid of 0, the pid for our zsched process,
	 * anything the security policy doesn't allow us to look at (as on
	 * Linux, with the credentials the file was opened with), and
	 * processes that are not in the zone.
	 */
	if (p->p_stat == SIDL ||
	    (p->p_flag & SSYS) != 0 ||
	    p->p_pid == 0 ||
	    p->p_pid == curproc->p_zone->zone_zsched->p_pid ||
	    secpolicy_basic_procinfo(cr, p, curproc) != 0 ||
	    p->p_zone->zone_id != curproc->p_zone->zone_id) {
		mutex_exit(&pidlock);
		return (ESRCH);
	}

	/*
	 * Ignore writes for PID which is not an lx-branded process or with
	 * no threads.
	 */

	mutex_enter(&p->p_lock);
	mutex_exit(&pidlock);
	if (p->p_brand != &lx_brand || (t = p->p_tlist) == NULL ||
	    p->p_flag & SEXITING) {
		mutex_exit(&p->p_lock);
		return (0);
	}

	mutex_enter(&cgm->cg_contents);

	ncn = cgrp_cg_hash_lookup(cgm, cg_id);
	if (ncn == NULL) {
		/* The cgroup was removed after we looked up its ID. */
		mutex_exit(&cgm->cg_contents);
		mutex_exit(&p->p_lock);
		return (ENODEV);
	}

	do {
		lx_lwp_data_t *plwpd = ttolxlwp(t);

		if (plwpd == NULL) {
			t = t->t_forw;
			continue;
		}

		if (typ == CG_WR_PROCS) {
			if (plwpd->br_cgroupid == cg_id) {
				t = t->t_forw;
				continue;
			}
			if (CG_IS_V2(cgm)) {
				uint_t src_id = cgrp_cg_lwp_lookup(cgm,
				    plwpd->br_cgroupid)->cgn_id;

				if (!checked || src_id != checked_id) {
					/*
					 * Check access to the common ancestor
					 * before we move anything. Drop our
					 * locks first, since the access check
					 * can block, and start over after.
					 */
					mutex_exit(&cgm->cg_contents);
					mutex_exit(&p->p_lock);
					error = cgrp_procs_ancestor_access(cgm,
					    src_id, cg_id, cr);
					if (error != 0)
						return (error);
					checked = B_TRUE;
					checked_id = src_id;
					goto restart;
				}
			}
			if (cgrp_thr_move(cgm, plwpd, ncn, cg_id, p)) {
				/*
				 * We dropped all of the locks so we need to
				 * start over.
				 */
				goto restart;
			}
		} else if (plwpd->br_pid == pid) {
			/*
			 * Type is CG_WR_TASKS and we found the task. If it is
			 * already in this cgroup there is nothing to do, but
			 * like Linux, we report success.
			 */
			error = 0;
			if (plwpd->br_cgroupid != cg_id &&
			    cgrp_thr_move(cgm, plwpd, ncn, cg_id, p)) {
				goto done;
			}
			break;
		}
		t = t->t_forw;
	} while (t != p->p_tlist);

	mutex_exit(&cgm->cg_contents);
	mutex_exit(&p->p_lock);
done:

	return (error);
}

/*
 * User-level is writing a pid string. We need to get that string and convert
 * it to a pid. The user-level code has to completely write an entire pid
 * string at once. The user-level code could write multiple strings (delimited
 * by newline) although that is frowned upon. However, we must handle this
 * case too. Thus we consume the input one byte at a time until we get a whole
 * pid string. We can't consume more than a byte at a time since otherwise we
 * might be left with a partial pid string.
 */
static int
cgrp_get_pid_str(struct uio *uio, pid_t *pid)
{
	char buf[16];	/* big enough for a pid string */
	int i;
	int error;
	char *p = &buf[0];
	char *ep;
	long pidnum;

	bzero(buf, sizeof (buf));
	for (i = 0; uio->uio_resid > 0 && i < sizeof (buf); i++, p++) {
		error = uiomove(p, 1, UIO_WRITE, uio);
		if (error != 0)
			return (error);
		if (buf[i] == '\n') {
			buf[i] = '\0';
			break;
		}
	}

	if (buf[0] == '\0' || i >= sizeof (buf)) /* no input or too long */
		return (EINVAL);

	error = ddi_strtol(buf, &ep, 10, &pidnum);
	if (error != 0 || *ep != '\0' || pidnum > maxpid || pidnum < 0)
		return (EINVAL);

	*pid = (pid_t)pidnum;
	return (0);
}

static int
cgrp_wr_notify(cgrp_mnt_t *cgm, cgrp_node_t *cn, struct uio *uio)
{
	int error;
	uint_t value;

	/*
	 * This is cheesy but since we only take a 0 or 1 value we can
	 * let the pid_str function do the uio string conversion.
	 */
	error = cgrp_get_pid_str(uio, (pid_t *)&value);
	if (error != 0)
		return (error);

	if (value != 0 && value != 1)
		return (EINVAL);

	/* The flag is on the containing dir. */
	mutex_enter(&cgm->cg_contents);
	if (cn->cgn_parent == NULL) {
		error = ENODEV;
	} else {
		cn->cgn_parent->cgn_notify = value;
	}
	mutex_exit(&cgm->cg_contents);
	return (error);
}

#define	CGRP_ISSPACE(c)	((c) == ' ' || (c) == '\t' || (c) == '\n' || \
	(c) == '\r' || (c) == '\v' || (c) == '\f')

/*
 * Handle a write to the release_agent pseudo file (cgroup v1). Like Linux,
 * each write replaces the whole agent path, with leading and trailing
 * whitespace removed, and the file offset is ignored.
 */
static int
cgrp_wr_rel_agent(cgrp_mnt_t *cgm, struct uio *uio)
{
	size_t len = uio->uio_resid;
	char *buf, *start, *end;
	int error;

	if (len > MAXPATHLEN)
		return (EFBIG);

	/*
	 * Copy in without holding cg_contents (which the lwp fork and exit
	 * hooks need), since copying in can fault and block for a long time.
	 * If it fails, the agent path is left unchanged.
	 */
	buf = kmem_alloc(CGRP_AGENT_LEN, KM_SLEEP);
	if ((error = uiomove(buf, len, UIO_WRITE, uio)) != 0) {
		kmem_free(buf, CGRP_AGENT_LEN);
		return (error);
	}
	buf[len] = '\0';

	for (start = buf; CGRP_ISSPACE(*start); start++)
		;
	end = start + strlen(start);
	while (end > start && CGRP_ISSPACE(end[-1]))
		*--end = '\0';

	mutex_enter(&cgm->cg_contents);
	(void) strlcpy(cgm->cg_agent, start, sizeof (cgm->cg_agent));
	mutex_exit(&cgm->cg_contents);

	kmem_free(buf, CGRP_AGENT_LEN);
	return (0);
}

static int
cgrp_wr_proc_or_task(cgrp_mnt_t *cgm, cgrp_node_t *cn, struct uio *uio,
    cgrp_wr_type_t typ, cred_t *cr)
{
	uint_t cg_id;
	int error;
	pid_t pidnum;

	if ((error = cgrp_parent_id(cgm, cn, &cg_id)) != 0)
		return (error);

	while (uio->uio_resid > 0) {
		error = cgrp_get_pid_str(uio, &pidnum);
		if (error != 0)
			return (error);

		error = cgrp_proc_set_id(cgm, cg_id, pidnum, typ, cr);
		if (error != 0)
			return (error);
	}

	return (0);
}

/*
 * Copy in a (short) string written to a cgroup v2 pseudo file. Trailing
 * whitespace is removed.
 */
static int
cgrp_get_wr_str(struct uio *uio, char *buf, size_t blen)
{
	size_t len = uio->uio_resid;
	int error;

	if (len >= blen)
		return (EINVAL);

	error = uiomove(buf, len, UIO_WRITE, uio);
	if (error != 0)
		return (error);
	buf[len] = '\0';

	while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == ' ' ||
	    buf[len - 1] == '\t'))
		buf[--len] = '\0';

	return (0);
}

/*
 * Handle a write to cgroup.subtree_control. The input is a space separated
 * list of "+<controller>" or "-<controller>" tokens. Since we do not emulate
 * any controllers, any controller name is an error, just as it is on Linux
 * for a controller which is not available.
 */
static int
cgrp_wr_subtree_ctl(struct uio *uio)
{
	char buf[256];
	char *p;
	int error;

	if ((error = cgrp_get_wr_str(uio, buf, sizeof (buf))) != 0)
		return (error);

	for (p = buf; *p != '\0'; p++) {
		if (*p != ' ' && *p != '\t' && *p != '\n')
			return (ENOENT);
	}

	return (0);
}

/*
 * Handle a write to cgroup.type. Only "domain" cgroups are supported; we do
 * not support threaded cgroups.
 */
static int
cgrp_wr_type(struct uio *uio)
{
	char buf[32];
	int error;

	if ((error = cgrp_get_wr_str(uio, buf, sizeof (buf))) != 0)
		return (error);

	if (strcmp(buf, "domain") == 0)
		return (0);
	if (strcmp(buf, "threaded") == 0)
		return (EOPNOTSUPP);
	return (EINVAL);
}

/*
 * Handle a write to cgroup.max.depth or cgroup.max.descendants. As on Linux,
 * the value is either "max" or a non-negative integer, and the limits are
 * enforced when a cgroup is created (see cgrp_mkdir()).
 */
static int
cgrp_wr_max(cgrp_mnt_t *cgm, cgrp_node_t *cn, struct uio *uio)
{
	char buf[32];
	char *p, *ep;
	long val;
	int error;

	if ((error = cgrp_get_wr_str(uio, buf, sizeof (buf))) != 0)
		return (error);

	for (p = buf; *p == ' ' || *p == '\t' || *p == '\n'; p++)
		;
	if (strcmp(p, "max") == 0) {
		val = CGRP_LIMIT_MAX;
	} else {
		if (*p == '\0')
			return (EINVAL);
		error = ddi_strtol(p, &ep, 0, &val);
		if ((error != 0 && error != ERANGE) || *ep != '\0')
			return (EINVAL);
		if (error == ERANGE || val < 0 || val > CGRP_LIMIT_MAX)
			return (ERANGE);
	}

	mutex_enter(&cgm->cg_contents);
	if (cn->cgn_parent == NULL) {
		mutex_exit(&cgm->cg_contents);
		return (ENODEV);
	}
	if (cn->cgn_type == CG_MAX_DEPTH)
		cn->cgn_parent->cgn_max_depth = (int)val;
	else
		cn->cgn_parent->cgn_max_desc = (int)val;
	mutex_exit(&cgm->cg_contents);

	return (0);
}

/*
 * Check the cgroup.max.depth and cgroup.max.descendants limits of 'parent'
 * and all of its ancestors before creating a cgroup in 'parent', as Linux
 * does in cgroup_check_hierarchy_limits().
 */
static boolean_t
cgrp_check_limits(cgrp_mnt_t *cgm, cgrp_node_t *parent)
{
	cgrp_node_t *cn;
	int level = 0;

	ASSERT(MUTEX_HELD(&cgm->cg_contents));

	for (cn = parent; cn != NULL; cn = cgrp_cg_parent(cgm, cn)) {
		if (cn->cgn_ndesc >= (uint_t)cn->cgn_max_desc)
			return (B_FALSE);
		if (level >= cn->cgn_max_depth)
			return (B_FALSE);
		level++;
	}
	return (B_TRUE);
}

static int
cgrp_wr(cgrp_mnt_t *cgm, cgrp_node_t *cn, struct uio *uio, cred_t *cr)
{
	int error = 0;
	rlim64_t limit = uio->uio_llimit;
	uint_t cg_id;

	ASSERT(CGNTOV(cn)->v_type == VREG);

	if (uio->uio_loffset < 0)
		return (EINVAL);

	if (limit == RLIM64_INFINITY || limit > MAXOFFSET_T)
		limit = MAXOFFSET_T;

	if (uio->uio_loffset >= MAXOFF_T)
		return (EFBIG);

	if (uio->uio_resid == 0)
		return (0);

	if (limit > MAXOFF_T)
		limit = MAXOFF_T;

	/*
	 * Fail writes to any file of a removed cgroup with ENODEV. Handlers
	 * which act on the cgroup check this again under cg_contents, but
	 * this also covers the ones which don't change any state.
	 */
	if ((error = cgrp_parent_id(cgm, cn, &cg_id)) != 0)
		return (error);

	switch (cn->cgn_type) {
	case CG_NOTIFY:
		error = cgrp_wr_notify(cgm, cn, uio);
		break;
	case CG_PROCS:
		error = cgrp_wr_proc_or_task(cgm, cn, uio, CG_WR_PROCS, cr);
		break;
	case CG_REL_AGENT:
		error = cgrp_wr_rel_agent(cgm, uio);
		break;
	case CG_TASKS:
		error = cgrp_wr_proc_or_task(cgm, cn, uio, CG_WR_TASKS, cr);
		break;
	case CG_THREADS:
		/*
		 * Threads can only be migrated individually within a threaded
		 * subtree, which we do not support.
		 */
		error = EOPNOTSUPP;
		break;
	case CG_SUBTREE_CTL:
		error = cgrp_wr_subtree_ctl(uio);
		break;
	case CG_TYPE:
		error = cgrp_wr_type(uio);
		break;
	case CG_MAX_DEPTH:
	case CG_MAX_DESC:
		error = cgrp_wr_max(cgm, cn, uio);
		break;
	case CG_CONTROLLERS:
	case CG_EVENTS:
	case CG_STAT:
		/* read-only files */
		error = EACCES;
		break;
	default:
		VERIFY(0);
	}

	return (error);
}

/*
 * Copy the portion of the generated pseudo file contents in 'buf' which
 * corresponds to the uio offset out to the reader.
 */
static int
cgrp_rd_buf(const char *buf, size_t len, struct uio *uio)
{
	if (uio->uio_offset >= (offset_t)len)
		return (0);

	len -= uio->uio_offset;
	if (uio->uio_resid < len)
		len = uio->uio_resid;

	return (uiomove((void *)&buf[uio->uio_offset], len, UIO_READ, uio));
}

/*
 * Read one of the cgroup v2 pseudo files whose contents are generated from
 * the state of the cgroup.
 */
static int
cgrp_rd_v2(cgrp_mnt_t *cgm, cgrp_node_t *cn, struct uio *uio)
{
	char buf[128];
	size_t len = 0;
	cgrp_node_t *dir;

	mutex_enter(&cgm->cg_contents);
	/* the state is on the containing dir */
	if ((dir = cn->cgn_parent) == NULL) {
		mutex_exit(&cgm->cg_contents);
		return (ENODEV);
	}
	switch (cn->cgn_type) {
	case CG_CONTROLLERS:
	case CG_SUBTREE_CTL:
		/* no controllers are available */
		len = snprintf(buf, sizeof (buf), "\n");
		break;
	case CG_EVENTS:
		len = snprintf(buf, sizeof (buf), "populated %u\nfrozen 0\n",
		    dir->cgn_subtree_cnt > 0 ? 1 : 0);
		break;
	case CG_TYPE:
		len = snprintf(buf, sizeof (buf), "domain\n");
		break;
	case CG_MAX_DEPTH:
	case CG_MAX_DESC: {
		int val = (cn->cgn_type == CG_MAX_DEPTH) ?
		    dir->cgn_max_depth : dir->cgn_max_desc;

		if (val == CGRP_LIMIT_MAX)
			len = snprintf(buf, sizeof (buf), "max\n");
		else
			len = snprintf(buf, sizeof (buf), "%d\n", val);
		break;
	}
	case CG_STAT:
		len = snprintf(buf, sizeof (buf),
		    "nr_descendants %u\nnr_dying_descendants 0\n",
		    dir->cgn_ndesc);
		break;
	default:
		VERIFY(0);
	}
	mutex_exit(&cgm->cg_contents);

	return (cgrp_rd_buf(buf, MIN(len, sizeof (buf) - 1), uio));
}

/*
 * Read value from the notify_on_release pseudo file on the parent node
 * (which is the actual cgroup node).
 */
static int
cgrp_rd_notify(cgrp_mnt_t *cgm, cgrp_node_t *cn, struct uio *uio)
{
	int len;
	int error = 0;
	char buf[16];
	char *rdp;
	uint_t value;

	/* the flag is on the containing dir */
	mutex_enter(&cgm->cg_contents);
	if (cn->cgn_parent == NULL) {
		mutex_exit(&cgm->cg_contents);
		return (ENODEV);
	}
	value = cn->cgn_parent->cgn_notify;
	mutex_exit(&cgm->cg_contents);

	len = snprintf(buf, sizeof (buf), "%u\n", value);
	if (uio->uio_offset > len)
		return (0);

	len -= uio->uio_offset;
	rdp = &buf[uio->uio_offset];
	len = (uio->uio_resid < len) ? uio->uio_resid : len;

	error = uiomove(rdp, len, UIO_READ, uio);
	return (error);
}

/*
 * Read value from the release_agent pseudo file.
 */
static int
cgrp_rd_rel_agent(cgrp_mnt_t *cgm, struct uio *uio)
{
	char *buf;
	size_t len;
	int error;

	/*
	 * Copy the agent path, so that we don't hold cg_contents (which the
	 * lwp fork and exit hooks need) while copying out to the reader.
	 */
	buf = kmem_alloc(CGRP_AGENT_LEN, KM_SLEEP);
	mutex_enter(&cgm->cg_contents);
	(void) strlcpy(buf, cgm->cg_agent, CGRP_AGENT_LEN);
	mutex_exit(&cgm->cg_contents);

	len = strlen(buf);
	error = cgrp_rd_buf(buf, len, uio);
	kmem_free(buf, CGRP_AGENT_LEN);

	return (error);
}

/*
 * Read pids from the cgroup.procs pseudo file. We have to look at all of the
 * processes to find applicable ones, then report pids for any process which
 * has at least one of its threads in the cgroup. This matches cgroup v1 on
 * Linux, where the threads of a process can be in different cgroups (via the
 * tasks file) and such a process is listed in each of them. In cgroup v2 all
 * threads of a process are always in the same cgroup.
 */
static int
cgrp_rd_procs(cgrp_mnt_t *cgm, cgrp_node_t *cn, struct uio *uio)
{
	int i;
	ssize_t offset = 0;
	ssize_t uresid;
	zoneid_t zoneid = curproc->p_zone->zone_id;
	int error = 0;
	pid_t initpid = curproc->p_zone->zone_proc_initpid;
	pid_t schedpid = curproc->p_zone->zone_zsched->p_pid;
	uint_t cg_id;

	if ((error = cgrp_parent_id(cgm, cn, &cg_id)) != 0)
		return (error);

	/* Scan all of the process entries */
	for (i = 1; i < v.v_proc && (uresid = uio->uio_resid) > 0; i++) {
		proc_t *p;
		ssize_t len;
		pid_t pid;
		char buf[16];
		char *rdp;
		kthread_t *t;
		boolean_t in_cg;

		mutex_enter(&pidlock);
		/*
		 * Skip indices for which there is no pid_entry, PIDs for
		 * which there is no corresponding process, system processes,
		 * a PID of 0, the pid for our zsched process,  anything the
		 * security policy doesn't allow us to look at, its not an
		 * lx-branded process and processes that are not in the zone.
		 */
		if ((p = pid_entry(i)) == NULL ||
		    p->p_stat == SIDL ||
		    (p->p_flag & SSYS) != 0 ||
		    p->p_pid == 0 ||
		    p->p_pid == schedpid ||
		    secpolicy_basic_procinfo(CRED(), p, curproc) != 0 ||
		    p->p_brand != &lx_brand ||
		    p->p_zone->zone_id != zoneid) {
			mutex_exit(&pidlock);
			continue;
		}

		mutex_enter(&p->p_lock);
		if ((t = p->p_tlist) == NULL) {
			/* no threads, skip it */
			mutex_exit(&p->p_lock);
			mutex_exit(&pidlock);
			continue;
		}

		/*
		 * Check if any thread is in this cgroup.
		 */
		in_cg = B_FALSE;
		mutex_enter(&cgm->cg_contents);
		do {
			lx_lwp_data_t *plwpd = ttolxlwp(t);
			if (plwpd != NULL && cgrp_cg_lwp_lookup(cgm,
			    plwpd->br_cgroupid)->cgn_id == cg_id) {
				in_cg = B_TRUE;
				break;
			}

			t = t->t_forw;
		} while (t != p->p_tlist);
		mutex_exit(&cgm->cg_contents);

		mutex_exit(&p->p_lock);
		if (!in_cg) {
			/* None of the threads of this proc is in this cgroup */
			mutex_exit(&pidlock);
			continue;
		}

		/*
		 * Convert pid to the Linux default of 1 if we're the zone's
		 * init process, otherwise use the value from the proc struct
		 */
		if (p->p_pid == initpid) {
			pid = 1;
		} else {
			pid = p->p_pid;
		}

		mutex_exit(&pidlock);

		/*
		 * Generate pid line and write all or part of it if we're
		 * in the right spot within the pseudo file.
		 */
		len = snprintf(buf, sizeof (buf), "%u\n", pid);
		if ((offset + len) > uio->uio_offset) {
			int diff = (int)(uio->uio_offset - offset);

			ASSERT(diff < len);
			offset += diff;
			rdp = &buf[diff];
			len -= diff;
			if (len > uresid)
				len = uresid;

			error = uiomove(rdp, len, UIO_READ, uio);
			if (error != 0)
				return (error);
		}
		offset += len;
	}

	return (0);
}

/*
 * Collect the IDs of the threads of process 'p' which are in cgroup 'cg_id'
 * into 'tids', which has room for 'n' IDs. Returns the number of IDs.
 * The caller holds P_PR_LOCK, p_lock and cg_contents.
 */
static uint_t
cgrp_proc_tasks(cgrp_mnt_t *cgm, uint_t cg_id, proc_t *p, pid_t initpid,
    pid_t *tids, uint_t n)
{
	kthread_t *t;
	uint_t cnt = 0;

	ASSERT(p->p_proc_flag & P_PR_LOCK);
	ASSERT(MUTEX_HELD(&p->p_lock));
	ASSERT(MUTEX_HELD(&cgm->cg_contents));

	if ((t = p->p_tlist) == NULL)
		return (0);
	do {
		lx_lwp_data_t *plwpd = ttolxlwp(t);

		if (plwpd != NULL && cnt < n &&
		    cgrp_cg_lwp_lookup(cgm, plwpd->br_cgroupid)->cgn_id ==
		    cg_id) {
			/*
			 * Convert taskid to the Linux default of 1 if
			 * we're the zone's init process.
			 */
			tids[cnt++] = (plwpd->br_pid == initpid) ? 1 :
			    plwpd->br_pid;
		}
		t = t->t_forw;
	} while (t != p->p_tlist);

	return (cnt);
}

/*
 * Copy out the part of the list of thread IDs 'tids' which corresponds to
 * the uio offset. '*offset' is the file offset of the start of the list,
 * and is advanced past it.
 */
static int
cgrp_rd_tids(pid_t *tids, uint_t cnt, ssize_t *offset, struct uio *uio)
{
	uint_t i;

	for (i = 0; i < cnt && uio->uio_resid > 0; i++) {
		char buf[16];
		int len;

		len = snprintf(buf, sizeof (buf), "%u\n", (uint_t)tids[i]);
		if ((*offset + len) > uio->uio_offset) {
			int diff = (int)(uio->uio_offset - *offset);
			int error;

			ASSERT(diff >= 0 && diff < len);
			*offset += diff;
			len -= diff;
			if (len > uio->uio_resid)
				len = uio->uio_resid;

			error = uiomove(&buf[diff], len, UIO_READ, uio);
			if (error != 0)
				return (error);
		}
		*offset += len;
	}

	return (0);
}

/*
 * Read PIDs from the tasks pseudo file.  In order to do this, the process
 * table is walked, searching for entries which are in the correct state and
 * match this zone.  The LX emulated PIDs will be reported from branded entries
 * which fulfill the criteria.  The IDs of a process's threads in the cgroup
 * are collected with PR_LOCK, p_lock and cg_contents held, and copied out
 * once they have all been dropped, since copying out can fault and block
 * for a long time, and cg_contents is needed by the lwp fork and exit hooks.
 *
 * Note: If the buffer is filled and the accessing process is forced into a
 * subsequent read, the reported threads may changes while locks are dropped in
 * the mean time.
 */
static int
cgrp_rd_tasks(cgrp_mnt_t *cgm, cgrp_node_t *cn, struct uio *uio)
{
	int i;
	ssize_t offset = 0;
	zoneid_t zoneid = curproc->p_zone->zone_id;
	cred_t *cred = CRED();
	int error = 0;
	pid_t initpid = curproc->p_zone->zone_proc_initpid;
	uint_t cg_id;

	if ((error = cgrp_parent_id(cgm, cn, &cg_id)) != 0)
		return (error);

	/* Scan all of the process entries */
	for (i = 1; i < v.v_proc && uio->uio_resid > 0; i++) {
		proc_t *p;
		pid_t *tids;
		uint_t n, cnt;

		mutex_enter(&pidlock);
		for (;;) {
			if ((p = pid_entry(i)) == NULL) {
				/* Quickly move onto the next slot */
				if (++i < v.v_proc) {
					continue;
				} else {
					mutex_exit(&pidlock);
					break;
				}
			}

			/*
			 * Check if this process would even be of interest to
			 * cgroupfs before attempting to acquire its PR_LOCK.
			 */
			mutex_enter(&p->p_lock);
			mutex_exit(&pidlock);
			if (p->p_brand != &lx_brand ||
			    p->p_zone->zone_id != zoneid) {
				mutex_exit(&p->p_lock);
				p = NULL;
				break;
			}

			/* Attempt to grab P_PR_LOCK. */
			error = sprtrylock_proc(p);
			if (error == 0) {
				/* Success */
				break;
			} else if (error < 0) {
				/*
				 * This process is not in a state where
				 * P_PR_LOCK can be acquired.  It either
				 * belongs to the system or is a zombie.
				 * Regardless, give up and move on.
				 */
				mutex_exit(&p->p_lock);
				p = NULL;
				break;
			} else {
				/*
				 * Wait until P_PR_LOCK is no longer contended
				 * and attempt to acquire it again.  Since the
				 * process may have changed state, the entry
				 * lookup must be repeated.
				 */
				sprwaitlock_proc(p);
				mutex_enter(&pidlock);
			}
		}

		if (p == NULL) {
			continue;
		} else if (secpolicy_basic_procinfo(cred, p, curproc) != 0) {
			sprunlock(p);
			continue;
		}

		/*
		 * P_PR_LOCK keeps threads from exiting, but new ones can still
		 * be created; any created after we sample p_lwpcnt are left
		 * out, just like those created after this read.
		 */
		if ((n = p->p_lwpcnt) == 0) {
			sprunlock(p);
			continue;
		}
		mutex_exit(&p->p_lock);
		tids = kmem_alloc(n * sizeof (pid_t), KM_SLEEP);
		mutex_enter(&p->p_lock);

		mutex_enter(&cgm->cg_contents);
		cnt = cgrp_proc_tasks(cgm, cg_id, p, initpid, tids, n);
		mutex_exit(&cgm->cg_contents);
		sprunlock(p);

		error = cgrp_rd_tids(tids, cnt, &offset, uio);
		kmem_free(tids, n * sizeof (pid_t));
		if (error != 0)
			return (error);
	}

	return (0);
}

static int
cgrp_rd(cgrp_mnt_t *cgm, cgrp_node_t *cn, struct uio *uio)
{
	int error = 0;

	if (uio->uio_loffset >= MAXOFF_T)
		return (0);
	if (uio->uio_loffset < 0)
		return (EINVAL);
	if (uio->uio_resid == 0)
		return (0);

	switch (cn->cgn_type) {
	case CG_NOTIFY:
		error = cgrp_rd_notify(cgm, cn, uio);
		break;
	case CG_PROCS:
		error = cgrp_rd_procs(cgm, cn, uio);
		break;
	case CG_REL_AGENT:
		error = cgrp_rd_rel_agent(cgm, uio);
		break;
	case CG_TASKS:
	case CG_THREADS:
		error = cgrp_rd_tasks(cgm, cn, uio);
		break;
	case CG_CONTROLLERS:
	case CG_SUBTREE_CTL:
	case CG_EVENTS:
	case CG_TYPE:
	case CG_MAX_DEPTH:
	case CG_MAX_DESC:
	case CG_STAT:
		error = cgrp_rd_v2(cgm, cn, uio);
		break;
	default:
		VERIFY(0);
	}

	return (error);
}

/* ARGSUSED2 */
static int
cgrp_read(struct vnode *vp, struct uio *uiop, int ioflag, cred_t *cred,
    struct caller_context *ct)
{
	cgrp_node_t *cn = VTOCGN(vp);
	cgrp_mnt_t *cgm = VTOCGM(vp);
	int error;

	/*
	 * We don't support reading non-regular files
	 */
	if (vp->v_type == VDIR)
		return (EISDIR);
	if (vp->v_type != VREG)
		return (EINVAL);
	error = cgrp_rd(cgm, cn, uiop);

	return (error);
}

/* ARGSUSED */
static int
cgrp_write(struct vnode *vp, struct uio *uiop, int ioflag, struct cred *cred,
    struct caller_context *ct)
{
	cgrp_node_t *cn = VTOCGN(vp);
	cgrp_mnt_t *cgm = VTOCGM(vp);
	int error;

	/*
	 * We don't support writing to non-regular files
	 */
	if (vp->v_type != VREG)
		return (EINVAL);

	if (ioflag & FAPPEND) {
		/* In append mode start at end of file. */
		uiop->uio_loffset = cn->cgn_size;
	}

	error = cgrp_wr(cgm, cn, uiop, cred);

	return (error);
}

/* ARGSUSED2 */
static int
cgrp_getattr(struct vnode *vp, struct vattr *vap, int flags, struct cred *cred,
    caller_context_t *ct)
{
	cgrp_node_t *cn = VTOCGN(vp);
	cgrp_mnt_t *cgm;

	cgm = VTOCGM(cn->cgn_vnode);
	mutex_enter(&cgm->cg_contents);
	vap->va_type = vp->v_type;
	vap->va_mode = cn->cgn_mode & MODEMASK;
	vap->va_uid = cn->cgn_uid;
	vap->va_gid = cn->cgn_gid;
	vap->va_fsid = cn->cgn_fsid;
	vap->va_nodeid = (ino64_t)cn->cgn_nodeid;
	vap->va_nlink = cn->cgn_nlink;
	vap->va_size = (u_offset_t)cn->cgn_size;
	vap->va_atime = cn->cgn_atime;
	vap->va_mtime = cn->cgn_mtime;
	vap->va_ctime = cn->cgn_ctime;
	vap->va_blksize = PAGESIZE;
	vap->va_rdev = cn->cgn_rdev;
	vap->va_seq = cn->cgn_seq;

	vap->va_nblocks = (fsblkcnt64_t)btodb(ptob(btopr(vap->va_size)));
	mutex_exit(&cgm->cg_contents);
	return (0);
}

/*ARGSUSED4*/
static int
cgrp_setattr(struct vnode *vp, struct vattr *vap, int flags, struct cred *cred,
    caller_context_t *ct)
{
	cgrp_node_t *cn = VTOCGN(vp);
	cgrp_mnt_t *cgm;
	int error = 0;
	struct vattr *get;
	long mask;

	/*
	 * Cannot set these attributes. Note that va_mode is only valid when
	 * AT_MODE is set; e.g. chown(2) leaves it uninitialized.
	 */
	if ((vap->va_mask & AT_NOSET) || (vap->va_mask & AT_XVATTR) ||
	    ((vap->va_mask & AT_MODE) &&
	    (vap->va_mode & (S_ISUID | S_ISGID))) ||
	    (vap->va_mask & AT_SIZE))
		return (EINVAL);

	cgm = VTOCGM(cn->cgn_vnode);
	mutex_enter(&cgm->cg_contents);

	get = &cn->cgn_attr;
	/*
	 * Change file access modes. Must be owner or have sufficient
	 * privileges.
	 */
	error = secpolicy_vnode_setattr(cred, vp, vap, get, flags, cgrp_taccess,
	    cn);

	if (error)
		goto out;

	mask = vap->va_mask;

	if (mask & AT_MODE) {
		get->va_mode &= S_IFMT;
		get->va_mode |= vap->va_mode & ~S_IFMT;
	}

	if (mask & AT_UID)
		get->va_uid = vap->va_uid;
	if (mask & AT_GID)
		get->va_gid = vap->va_gid;
	if (mask & AT_ATIME)
		get->va_atime = vap->va_atime;
	if (mask & AT_MTIME)
		get->va_mtime = vap->va_mtime;

	if (mask & (AT_UID | AT_GID | AT_MODE | AT_MTIME))
		gethrestime(&cn->cgn_ctime);

out:
	mutex_exit(&cgm->cg_contents);
	return (error);
}

/* ARGSUSED2 */
static int
cgrp_access(struct vnode *vp, int mode, int flags, struct cred *cred,
    caller_context_t *ct)
{
	cgrp_node_t *cn = VTOCGN(vp);
	cgrp_mnt_t *cgm;
	int error;

	cgm = VTOCGM(cn->cgn_vnode);
	mutex_enter(&cgm->cg_contents);
	error = cgrp_taccess(cn, mode, cred);
	mutex_exit(&cgm->cg_contents);
	return (error);
}

/* ARGSUSED3 */
static int
cgrp_lookup(struct vnode *dvp, char *nm, struct vnode **vpp,
    struct pathname *pnp, int flags, struct vnode *rdir, struct cred *cred,
    caller_context_t *ct, int *direntflags, pathname_t *realpnp)
{
	cgrp_node_t *cn = VTOCGN(dvp);
	cgrp_mnt_t *cgm;
	cgrp_node_t *ncn = NULL;
	int error;

	/* disallow extended attrs */
	if (flags & LOOKUP_XATTR)
		return (EINVAL);

	/*
	 * Null component name is a synonym for directory being searched.
	 */
	if (*nm == '\0') {
		VN_HOLD(dvp);
		*vpp = dvp;
		return (0);
	}
	ASSERT(cn);

	cgm = VTOCGM(cn->cgn_vnode);
	mutex_enter(&cgm->cg_contents);
	error = cgrp_dirlookup(cn, nm, &ncn, cred);
	mutex_exit(&cgm->cg_contents);

	if (error == 0) {
		ASSERT(ncn);
		*vpp = CGNTOV(ncn);
	}

	return (error);
}

/* ARGSUSED */
static int
cgrp_create(struct vnode *dvp, char *nm, struct vattr *vap,
    enum vcexcl exclusive, int mode, struct vnode **vpp, struct cred *cred,
    int flag, caller_context_t *ct, vsecattr_t *vsecp)
{
	cgrp_node_t *parent = VTOCGN(dvp);
	cgrp_node_t *cn = NULL;
	cgrp_mnt_t *cgm;
	int error;

	if (*nm == '\0')
		return (EPERM);

	cgm = VTOCGM(parent->cgn_vnode);
	mutex_enter(&cgm->cg_contents);
	error = cgrp_dirlookup(parent, nm, &cn, cred);
	if (error == 0) {		/* name found */
		ASSERT(cn);

		mutex_exit(&cgm->cg_contents);
		/*
		 * Creating an existing file, allow it except for the following
		 * errors.
		 */
		if (exclusive == EXCL) {
			error = EEXIST;
		} else if ((CGNTOV(cn)->v_type == VDIR) && (mode & VWRITE)) {
			error = EISDIR;
		} else {
			error = cgrp_taccess(cn, mode, cred);
		}
		if (error != 0) {
			cgnode_rele(cn);
			return (error);
		}
		*vpp = CGNTOV(cn);
		return (0);
	}
	mutex_exit(&cgm->cg_contents);

	/*
	 * cgroups doesn't allow creation of additional, non-subsystem specific
	 * files in a dir
	 */
	return (EPERM);
}

/* ARGSUSED3 */
static int
cgrp_remove(struct vnode *dvp, char *nm, struct cred *cred,
    caller_context_t *ct, int flags)
{
	cgrp_node_t *parent = VTOCGN(dvp);
	int error;
	cgrp_node_t *cn = NULL;
	cgrp_mnt_t *cgm;

	/*
	 * Removal of subsystem-specific files is not allowed but we need
	 * to return the correct error if they try to remove a non-existent
	 * file.
	 */

	cgm = VTOCGM(parent->cgn_vnode);
	mutex_enter(&cgm->cg_contents);
	error = cgrp_dirlookup(parent, nm, &cn, cred);
	mutex_exit(&cgm->cg_contents);
	if (error)
		return (error);

	ASSERT(cn);
	cgnode_rele(cn);
	return (EPERM);
}

/* ARGSUSED */
static int
cgrp_link(struct vnode *dvp, struct vnode *srcvp, char *cnm, struct cred *cred,
    caller_context_t *ct, int flags)
{
	/* cgroups doesn't support hard links */
	return (EPERM);
}

/*
 * Rename of subsystem-specific files is not allowed but we can rename
 * directories (i.e. sub-groups). We cannot mv subdirs from one group to
 * another so the src and dest vnode must be the same.
 */
/* ARGSUSED5 */
static int
cgrp_rename(
	struct vnode *odvp,	/* source parent vnode */
	char *onm,		/* source name */
	struct vnode *ndvp,	/* destination parent vnode */
	char *nnm,		/* destination name */
	struct cred *cred,
	caller_context_t *ct,
	int flags)
{
	cgrp_node_t *fromparent;
	cgrp_node_t *toparent;
	cgrp_node_t *fromcn = NULL;	/* source cgrp_node */
	cgrp_mnt_t *cgm = VTOCGM(odvp);
	int error, err;

	/* See cgrp_mkdir() */
	if (strchr(nnm, '\n') != NULL)
		return (EINVAL);

	fromparent = VTOCGN(odvp);
	toparent = VTOCGN(ndvp);

	if (fromparent != toparent)
		return (EIO);

	/* discourage additional use of toparent */
	toparent = NULL;

	mutex_enter(&cgm->cg_contents);

	/*
	 * Look up cgrp_node of file we're supposed to rename.
	 */
	error = cgrp_dirlookup(fromparent, onm, &fromcn, cred);
	if (error) {
		mutex_exit(&cgm->cg_contents);
		return (error);
	}

	if (fromcn->cgn_type != CG_CGROUP_DIR) {
		error = EPERM;
		goto done;
	}

	/*
	 * Make sure we can delete the old (source) entry.  This
	 * requires write permission on the containing directory.
	 */
	if (((error = cgrp_taccess(fromparent, VWRITE, cred)) != 0))
		goto done;

	/*
	 * Check for renaming to or from '.' or '..' or that
	 * fromcn == fromparent
	 */
	if ((onm[0] == '.' &&
	    (onm[1] == '\0' || (onm[1] == '.' && onm[2] == '\0'))) ||
	    (nnm[0] == '.' &&
	    (nnm[1] == '\0' || (nnm[1] == '.' && nnm[2] == '\0'))) ||
	    (fromparent == fromcn)) {
		error = EINVAL;
		goto done;
	}

	/*
	 * Link source to new target
	 */
	error = cgrp_direnter(cgm, fromparent, nnm, DE_RENAME,
	    fromcn, (struct vattr *)NULL,
	    (cgrp_node_t **)NULL, cred);

	if (error)
		goto done;

	/*
	 * Unlink from source.
	 */
	error = err = cgrp_dirdelete(fromparent, fromcn, onm, DR_RENAME, cred,
	    NULL);

	/*
	 * The following handles the case where our source cgrp_node was
	 * removed before we got to it.
	 */
	if (error == ENOENT)
		error = 0;

	if (err == 0) {
		vnevent_rename_src(CGNTOV(fromcn), odvp, onm, ct);
		vnevent_rename_dest_dir(ndvp, CGNTOV(fromcn), nnm, ct);
	}

done:
	mutex_exit(&cgm->cg_contents);
	cgnode_rele(fromcn);

	return (error);
}

/* ARGSUSED5 */
static int
cgrp_mkdir(struct vnode *dvp, char *nm, struct vattr *va, struct vnode **vpp,
    struct cred *cred, caller_context_t *ct, int flags, vsecattr_t *vsecp)
{
	cgrp_node_t *parent = VTOCGN(dvp);
	cgrp_node_t *self = NULL;
	cgrp_mnt_t *cgm = VTOCGM(dvp);
	int error;

	/*
	 * Like Linux, do not accept a newline in the name of a cgroup, since
	 * that would make /proc/<pid>/cgroup unparsable.
	 */
	if (strchr(nm, '\n') != NULL)
		return (EINVAL);

	mutex_enter(&cgm->cg_contents);

	/*
	 * Might be dangling directory.  Catch it here, because a ENOENT
	 * return from cgrp_dirlookup() is an "ok return". This must be
	 * checked with cg_contents held: the cgn_parent pointer of a removed
	 * directory is stale (nothing holds its old parent, which can be freed
	 * in turn), so we must not get to cgrp_check_limits() for one.
	 */
	if (parent->cgn_nlink == 0) {
		mutex_exit(&cgm->cg_contents);
		return (ENOENT);
	}

	error = cgrp_dirlookup(parent, nm, &self, cred);
	if (error == 0) {
		ASSERT(self != NULL);
		mutex_exit(&cgm->cg_contents);
		cgnode_rele(self);
		return (EEXIST);
	}
	if (error != ENOENT) {
		mutex_exit(&cgm->cg_contents);
		return (error);
	}

	if (CG_IS_V2(cgm) && !cgrp_check_limits(cgm, parent)) {
		mutex_exit(&cgm->cg_contents);
		return (EAGAIN);
	}

	error = cgrp_direnter(cgm, parent, nm, DE_MKDIR, (cgrp_node_t *)NULL,
	    va, &self, cred);
	if (error) {
		mutex_exit(&cgm->cg_contents);
		if (self != NULL)
			cgnode_rele(self);
		return (error);
	}
	if (CG_IS_V2(cgm))
		cgrp_ndesc_adjust(self, 1);
	mutex_exit(&cgm->cg_contents);
	*vpp = CGNTOV(self);
	return (0);
}

/* ARGSUSED4 */
static int
cgrp_rmdir(struct vnode *dvp, char *nm, struct vnode *cdir, struct cred *cred,
    caller_context_t *ct, int flags)
{
	cgrp_node_t *parent = VTOCGN(dvp);
	cgrp_mnt_t *cgm;
	cgrp_node_t *self = NULL;
	cgrp_node_t *rlist = NULL;
	struct vnode *vp;
	int error = 0;

	/*
	 * Return error when removing . and ..
	 */
	if (strcmp(nm, ".") == 0)
		return (EINVAL);
	if (strcmp(nm, "..") == 0)
		return (EEXIST); /* Should be ENOTEMPTY */

	cgm = VTOCGM(parent->cgn_vnode);
	mutex_enter(&cgm->cg_contents);

	error = cgrp_dirlookup(parent, nm, &self, cred);
	if (error) {
		mutex_exit(&cgm->cg_contents);
		return (error);
	}

	vp = CGNTOV(self);
	if (vp == dvp || vp == cdir) {
		error = EINVAL;
		goto done;
	}
	if (self->cgn_type != CG_CGROUP_DIR) {
		error = ENOTDIR;
		goto done;
	}

	cgm = (cgrp_mnt_t *)VFSTOCGM(self->cgn_vnode->v_vfsp);

	/*
	 * Check for the existence of any sub-cgroup directories or tasks in
	 * the cgroup. cgroup v2 reports EBUSY in this case.
	 */
	if (CG_IS_V2(cgm) &&
	    (self->cgn_subtree_cnt > 0 || CGN_HAS_SUBDIRS(self))) {
		error = EBUSY;
		goto done;
	}
	if (self->cgn_task_cnt > 0 || self->cgn_dirents > N_DIRENTS(cgm)) {
		error = EEXIST;
		/*
		 * Update atime because checking cn_dirents is logically
		 * equivalent to reading the directory
		 */
		gethrestime(&self->cgn_atime);
		goto done;
	}

	if (vn_vfswlock(vp)) {
		error = EBUSY;
		goto done;
	}
	if (vn_mountedvfs(vp) != NULL) {
		error = EBUSY;
	} else {
		error = cgrp_dirdelete(parent, self, nm, DR_RMDIR, cred,
		    &rlist);
		/* self->cgn_parent is still valid after the removal */
		if (error == 0 && CG_IS_V2(cgm))
			cgrp_ndesc_adjust(self, -1);
	}

	vn_vfsunlock(vp);

	if (!CG_IS_V2(cgm) && parent != cgm->cg_rootnode &&
	    parent->cgn_task_cnt == 0 &&
	    parent->cgn_dirents == N_DIRENTS(cgm) && parent->cgn_notify == 1) {
		cgrp_rel_agent_event(cgm, parent, B_FALSE);
		ASSERT(MUTEX_NOT_HELD(&cgm->cg_contents));
		goto dropped;
	}

done:
	mutex_exit(&cgm->cg_contents);
dropped:
	/* Release the pseudo file nodes, now that cg_contents is dropped */
	cgrp_rele_list(rlist, CGNTOV(self));
	vnevent_rmdir(CGNTOV(self), dvp, nm, ct);
	cgnode_rele(self);

	return (error);
}

/* ARGSUSED2 */
static int
cgrp_readdir(struct vnode *vp, struct uio *uiop, struct cred *cred, int *eofp,
    caller_context_t *ct, int flags)
{
	cgrp_node_t *cn = VTOCGN(vp);
	cgrp_mnt_t *cgm;
	cgrp_dirent_t *cdp;
	int error = 0;
	size_t namelen;
	struct dirent64 *dp;
	ulong_t offset;
	ulong_t total_bytes_wanted;
	long outcount = 0;
	long bufsize;
	int reclen;
	caddr_t outbuf;

	if (uiop->uio_loffset >= MAXOFF_T) {
		if (eofp)
			*eofp = 1;
		return (0);
	}

	if (uiop->uio_iovcnt != 1)
		return (EINVAL);

	if (vp->v_type != VDIR)
		return (ENOTDIR);

	cgm = VTOCGM(cn->cgn_vnode);
	mutex_enter(&cgm->cg_contents);

	if (cn->cgn_dir == NULL) {
		VERIFY(cn->cgn_nlink == 0);
		mutex_exit(&cgm->cg_contents);
		return (0);
	}

	/*
	 * Get space for multiple directory entries
	 */
	total_bytes_wanted = uiop->uio_iov->iov_len;
	bufsize = total_bytes_wanted + sizeof (struct dirent64);
	outbuf = kmem_alloc(bufsize, KM_SLEEP);

	/* LINTED: alignment */
	dp = (struct dirent64 *)outbuf;

	offset = 0;
	cdp = cn->cgn_dir;
	while (cdp) {
		namelen = strlen(cdp->cgd_name);	/* no +1 needed */
		offset = cdp->cgd_offset;
		if (offset >= uiop->uio_offset) {
			reclen = (int)DIRENT64_RECLEN(namelen);
			if (outcount + reclen > total_bytes_wanted) {
				if (!outcount) {
					/* Buffer too small for any entries. */
					error = EINVAL;
				}
				break;
			}
			ASSERT(cdp->cgd_cgrp_node != NULL);

			/* use strncpy(9f) to zero out uninitialized bytes */

			(void) strncpy(dp->d_name, cdp->cgd_name,
			    DIRENT64_NAMELEN(reclen));
			dp->d_reclen = (ushort_t)reclen;
			dp->d_ino = (ino64_t)cdp->cgd_cgrp_node->cgn_nodeid;
			dp->d_off = (offset_t)cdp->cgd_offset + 1;
			dp = (struct dirent64 *)((uintptr_t)dp + dp->d_reclen);
			outcount += reclen;
			ASSERT(outcount <= bufsize);
		}
		cdp = cdp->cgd_next;
	}

	if (!error)
		error = uiomove(outbuf, outcount, UIO_READ, uiop);

	if (!error) {
		/*
		 * If we reached the end of the list our offset should now be
		 * just past the end.
		 */
		if (!cdp) {
			offset += 1;
			if (eofp)
				*eofp = 1;
		} else if (eofp)
			*eofp = 0;
		uiop->uio_offset = offset;
	}
	gethrestime(&cn->cgn_atime);

	mutex_exit(&cgm->cg_contents);

	kmem_free(outbuf, bufsize);
	return (error);
}

/* ARGSUSED */
static int
cgrp_symlink(struct vnode *dvp, char *lnm, struct vattr *cva, char *cnm,
    struct cred *cred, caller_context_t *ct, int flags)
{
	/* cgroups doesn't support symlinks */
	return (EPERM);
}

/* ARGSUSED */
static void
cgrp_inactive(struct vnode *vp, struct cred *cred, caller_context_t *ct)
{
	cgrp_node_t *cn = VTOCGN(vp);
	cgrp_mnt_t *cgm = VFSTOCGM(vp->v_vfsp);

	mutex_enter(&cgm->cg_contents);
	mutex_enter(&vp->v_lock);
	ASSERT(vp->v_count >= 1);

	/*
	 * If we don't have the last hold or the link count is non-zero,
	 * there's little to do -- just drop our hold.
	 */
	if (vp->v_count > 1 || cn->cgn_nlink != 0) {
		vp->v_count--;
		mutex_exit(&vp->v_lock);
		mutex_exit(&cgm->cg_contents);
		return;
	}

	if (cn->cgn_forw == NULL)
		cgm->cg_rootnode->cgn_back = cn->cgn_back;
	else
		cn->cgn_forw->cgn_back = cn->cgn_back;
	cn->cgn_back->cgn_forw = cn->cgn_forw;

	mutex_exit(&vp->v_lock);
	mutex_exit(&cgm->cg_contents);

	/* Here's our chance to send invalid event */
	vn_invalid(CGNTOV(cn));

	vn_free(CGNTOV(cn));
	kmem_free(cn, sizeof (cgrp_node_t));
}

/* ARGSUSED */
static int
cgrp_seek(struct vnode *vp, offset_t ooff, offset_t *noffp,
    caller_context_t *ct)
{
	return ((*noffp < 0 || *noffp > MAXOFFSET_T) ? EINVAL : 0);
}

/* ARGSUSED */
static int
cgrp_rwlock(struct vnode *vp, int write_lock, caller_context_t *ctp)
{
	return (write_lock);
}

/* ARGSUSED */
static void
cgrp_rwunlock(struct vnode *vp, int write_lock, caller_context_t *ctp)
{
}

static int
cgrp_pathconf(struct vnode *vp, int cmd, ulong_t *valp, cred_t *cr,
    caller_context_t *ct)
{
	int error;

	switch (cmd) {
	case _PC_XATTR_EXISTS:
		if (vp->v_vfsp->vfs_flag & VFS_XATTR) {
			*valp = 0;	/* assume no attributes */
			error = 0;	/* okay to ask */
		} else {
			error = EINVAL;
		}
		break;
	case _PC_SATTR_ENABLED:
	case _PC_SATTR_EXISTS:
		*valp = vfs_has_feature(vp->v_vfsp, VFSFT_SYSATTR_VIEWS) &&
		    (vp->v_type == VREG || vp->v_type == VDIR);
		error = 0;
		break;
	case _PC_TIMESTAMP_RESOLUTION:
		/* nanosecond timestamp resolution */
		*valp = 1L;
		error = 0;
		break;
	default:
		error = fs_pathconf(vp, cmd, valp, cr, ct);
	}
	return (error);
}


struct vnodeops *cgrp_vnodeops;

const fs_operation_def_t cgrp_vnodeops_template[] = {
	VOPNAME_OPEN,		{ .vop_open = cgrp_open },
	VOPNAME_CLOSE,		{ .vop_close = cgrp_close },
	VOPNAME_READ,		{ .vop_read = cgrp_read },
	VOPNAME_WRITE,		{ .vop_write = cgrp_write },
	VOPNAME_GETATTR,	{ .vop_getattr = cgrp_getattr },
	VOPNAME_SETATTR,	{ .vop_setattr = cgrp_setattr },
	VOPNAME_ACCESS,		{ .vop_access = cgrp_access },
	VOPNAME_LOOKUP,		{ .vop_lookup = cgrp_lookup },
	VOPNAME_CREATE,		{ .vop_create = cgrp_create },
	VOPNAME_REMOVE,		{ .vop_remove = cgrp_remove },
	VOPNAME_LINK,		{ .vop_link = cgrp_link },
	VOPNAME_RENAME,		{ .vop_rename = cgrp_rename },
	VOPNAME_MKDIR,		{ .vop_mkdir = cgrp_mkdir },
	VOPNAME_RMDIR,		{ .vop_rmdir = cgrp_rmdir },
	VOPNAME_READDIR,	{ .vop_readdir = cgrp_readdir },
	VOPNAME_SYMLINK,	{ .vop_symlink = cgrp_symlink },
	VOPNAME_INACTIVE,	{ .vop_inactive = cgrp_inactive },
	VOPNAME_RWLOCK,		{ .vop_rwlock = cgrp_rwlock },
	VOPNAME_RWUNLOCK,	{ .vop_rwunlock = cgrp_rwunlock },
	VOPNAME_SEEK,		{ .vop_seek = cgrp_seek },
	VOPNAME_PATHCONF,	{ .vop_pathconf = cgrp_pathconf },
	VOPNAME_VNEVENT,	{ .vop_vnevent = fs_vnevent_support },
	NULL,			NULL
};
