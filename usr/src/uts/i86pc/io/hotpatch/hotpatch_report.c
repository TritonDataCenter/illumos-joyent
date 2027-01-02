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
 * Reports from replacement code.
 *
 * hotpatch_report() can be called in any context, interrupts included, so it
 * only counts, fires its SDT probe, and tries to leave a sample (who and
 * when) in its condition's slot. A slot goes FREE -> BUSY (the reporter fills
 * it) -> READY (published) and back to FREE when it is consumed; a reporter
 * that finds the slot taken counts a dropped sample and returns. Logging is
 * done by a thread of the driver's own, once a second while any patch is
 * registered: it takes the READY samples under hotpatch_lock, copies what it
 * will print, and prints with no lock held. Stopping the thread joins it, so
 * it has exited before the driver's text can go away.
 */

#include <sys/types.h>
#include <sys/kmem.h>
#include <sys/cpuvar.h>
#include <sys/proc.h>
#include <sys/user.h>
#include <sys/zone.h>
#include <sys/sdt.h>
#include <sys/atomic.h>
#include <sys/systm.h>
#include <sys/thread.h>
#include <sys/disp.h>
#include <sys/ddi.h>
#include <sys/sunddi.h>
#include <sys/cmn_err.h>
#include <sys/sysmacros.h>
#include <sys/hotpatch.h>

#include "hotpatch_impl.h"

hrtime_t hotpatch_report_interval = 10 * NANOSEC;
time_t hotpatch_disable_holdoff = 3600;

/* At most this many samples are logged per pass. */
#define	HOTPATCH_LOG_MAX	16

typedef struct hotpatch_logent {
	char		hl_name[HOTPATCH_NAMELEN];
	char		hl_id[HOTPATCH_COND_IDLEN];
	char		hl_desc[HOTPATCH_COND_DESCLEN];
	char		hl_comm[MAXCOMLEN + 1];
	int32_t		hl_pid;
	zoneid_t	hl_zoneid;
	boolean_t	hl_intr;
	uint64_t	hl_more;
} hotpatch_logent_t;

/* hotpatch_report_lock protects the two flags. */
static kmutex_t hotpatch_report_lock;
static kcondvar_t hotpatch_report_cv;
static boolean_t hotpatch_report_run;
static boolean_t hotpatch_report_woken;
static kt_did_t hotpatch_report_did;

/* Only the logging thread uses it. */
static hotpatch_logent_t hotpatch_log[HOTPATCH_LOG_MAX];

/* One slot for each of the patch's conditions, and one for any other index. */
void
hotpatch_report_alloc(hotpatch_t *hp, const hotpatch_desc_t *desc)
{
	hotpatch_condstat_t *cs;

	hp->hp_nconds = desc->hpd_nconds;
	hp->hp_cstat = kmem_zalloc((hp->hp_nconds + 1) *
	    sizeof (*hp->hp_cstat), KM_SLEEP);
	for (uint_t i = 0; i < hp->hp_nconds; i++) {
		cs = &hp->hp_cstat[i];
		(void) strlcpy(cs->hc_id, desc->hpd_conds[i].hpc_id,
		    sizeof (cs->hc_id));
		(void) strlcpy(cs->hc_desc, desc->hpd_conds[i].hpc_desc,
		    sizeof (cs->hc_desc));
	}
	cs = &hp->hp_cstat[hp->hp_nconds];
	(void) strlcpy(cs->hc_id, "unknown", sizeof (cs->hc_id));
	(void) strlcpy(cs->hc_desc, "unknown condition", sizeof (cs->hc_desc));
}

void
hotpatch_report_free(hotpatch_t *hp)
{
	if (hp->hp_cstat != NULL) {
		kmem_free(hp->hp_cstat, (hp->hp_nconds + 1) *
		    sizeof (*hp->hp_cstat));
	}
}

void
hotpatch_report(hotpatch_hdl_t hp, uint_t cond)
{
	uint_t idx = (cond < hp->hp_nconds) ? cond : hp->hp_nconds;
	hotpatch_condstat_t *cs = &hp->hp_cstat[idx];
	hotpatch_sample_t *s = &cs->hc_sample;

	atomic_inc_64(&hp->hp_reports);
	atomic_inc_64(&cs->hc_count);
	/*
	 * hp_report_last is written with no lock, from any context. It is one
	 * 64-bit store, which is atomic on amd64, so a reader sees some
	 * reporter's time, and that is all the disable holdoff needs.
	 */
	hp->hp_report_last = gethrtime_waitfree();
	DTRACE_PROBE3(hotpatch__report, char *, hp->hp_name, char *, cs->hc_id,
	    char *, cs->hc_desc);

	if (atomic_cas_32(&s->hsm_state, HSM_FREE, HSM_BUSY) != HSM_FREE) {
		atomic_inc_64(&cs->hc_dropped);
		return;
	}
	s->hsm_intr = servicing_interrupt();
	if (s->hsm_intr) {
		s->hsm_pid = -1;
		s->hsm_zoneid = ALL_ZONES;
		s->hsm_comm[0] = '\0';
	} else {
		proc_t *p = curproc;

		s->hsm_pid = p->p_pid;
		s->hsm_zoneid = p->p_zone->zone_id;
		bcopy(PTOU(p)->u_comm, s->hsm_comm, sizeof (s->hsm_comm));
		s->hsm_comm[sizeof (s->hsm_comm) - 1] = '\0';
	}
	membar_producer();
	s->hsm_state = HSM_READY;
}

/*
 * Take the READY samples of every patch, keeping at most one per patch every
 * hotpatch_report_interval for the log and counting the rest as not logged.
 */
static uint_t
hotpatch_report_collect(hotpatch_logent_t *log, uint_t max, hrtime_t now)
{
	uint_t n = 0;

	ASSERT(MUTEX_HELD(&hotpatch_lock));

	for (hotpatch_t *hp = list_head(&hotpatch_list); hp != NULL;
	    hp = list_next(&hotpatch_list, hp)) {
		for (uint_t i = 0; i <= hp->hp_nconds; i++) {
			hotpatch_sample_t *s = &hp->hp_cstat[i].hc_sample;
			hotpatch_logent_t *le = &log[n];
			uint64_t total;

			if (s->hsm_state != HSM_READY)
				continue;
			membar_consumer();
			total = hp->hp_reports;
			if (n < max && (hp->hp_report_logged == 0 ||
			    now - hp->hp_report_logged >=
			    hotpatch_report_interval)) {
				(void) strlcpy(le->hl_name, hp->hp_name,
				    sizeof (le->hl_name));
				(void) strlcpy(le->hl_id, hp->hp_cstat[i].hc_id,
				    sizeof (le->hl_id));
				(void) strlcpy(le->hl_desc,
				    hp->hp_cstat[i].hc_desc,
				    sizeof (le->hl_desc));
				(void) strlcpy(le->hl_comm, s->hsm_comm,
				    sizeof (le->hl_comm));
				le->hl_pid = s->hsm_pid;
				le->hl_zoneid = s->hsm_zoneid;
				le->hl_intr = s->hsm_intr;
				/*
				 * A reporter counts before it claims a slot,
				 * so total can be behind what was logged.
				 */
				le->hl_more = (total > hp->hp_reports_logged) ?
				    total - hp->hp_reports_logged - 1 : 0;
				hp->hp_report_logged = now;
				hp->hp_reports_logged = MAX(total,
				    hp->hp_reports_logged + 1);
				n++;
			}
			membar_producer();
			s->hsm_state = HSM_FREE;
		}
	}
	return (n);
}

static void
hotpatch_report_log(uint_t n)
{
	for (uint_t i = 0; i < n; i++) {
		hotpatch_logent_t *le = &hotpatch_log[i];
		char more[sizeof ("; 18446744073709551615 more not logged")] =
		    "";
		char zname[ZONENAME_MAX] = "?";
		zone_t *zone;

		if (le->hl_more != 0) {
			(void) snprintf(more, sizeof (more),
			    "; %lu more not logged", le->hl_more);
		}
		if (le->hl_intr) {
			cmn_err(CE_WARN, "hotpatch: %s: %s: %s "
			    "(in interrupt)%s", le->hl_name, le->hl_id,
			    le->hl_desc, more);
			continue;
		}
		/* The process chose its name, which could forge a log line. */
		for (char *p = le->hl_comm; *p != '\0'; p++) {
			if (*p < ' ' || *p > '~')
				*p = '?';
		}
		if ((zone = zone_find_by_id(le->hl_zoneid)) != NULL) {
			(void) strlcpy(zname, zone->zone_name, sizeof (zname));
			zone_rele(zone);
		}
		cmn_err(CE_WARN, "hotpatch: %s: %s: %s (pid %d %s, zone %s)%s",
		    le->hl_name, le->hl_id, le->hl_desc, le->hl_pid,
		    le->hl_comm, zname, more);
	}
}

/*
 * With no patch registered there is nothing to collect, and the thread sleeps
 * until hotpatch_report_wake() says one has been added.
 */
static void
hotpatch_report_thread(void *arg __unused)
{
	boolean_t idle = B_FALSE;

	mutex_enter(&hotpatch_report_lock);
	while (hotpatch_report_run) {
		uint_t n;

		if (idle && !hotpatch_report_woken) {
			cv_wait(&hotpatch_report_cv, &hotpatch_report_lock);
		} else {
			(void) cv_reltimedwait(&hotpatch_report_cv,
			    &hotpatch_report_lock, drv_usectohz(MICROSEC),
			    TR_CLOCK_TICK);
		}
		hotpatch_report_woken = B_FALSE;
		if (!hotpatch_report_run)
			break;
		mutex_exit(&hotpatch_report_lock);

		mutex_enter(&hotpatch_lock);
		idle = list_is_empty(&hotpatch_list);
		n = hotpatch_report_collect(hotpatch_log, HOTPATCH_LOG_MAX,
		    gethrtime());
		mutex_exit(&hotpatch_lock);
		hotpatch_report_log(n);

		mutex_enter(&hotpatch_report_lock);
	}
	mutex_exit(&hotpatch_report_lock);
	thread_exit();
}

void
hotpatch_report_wake(void)
{
	mutex_enter(&hotpatch_report_lock);
	hotpatch_report_woken = B_TRUE;
	cv_signal(&hotpatch_report_cv);
	mutex_exit(&hotpatch_report_lock);
}

void
hotpatch_report_start(void)
{
	mutex_init(&hotpatch_report_lock, NULL, MUTEX_DRIVER, NULL);
	cv_init(&hotpatch_report_cv, NULL, CV_DRIVER, NULL);
	hotpatch_report_run = B_TRUE;
	hotpatch_report_did = thread_create(NULL, 0, hotpatch_report_thread,
	    NULL, 0, &p0, TS_RUN, minclsyspri)->t_did;
}

void
hotpatch_report_stop(void)
{
	mutex_enter(&hotpatch_report_lock);
	hotpatch_report_run = B_FALSE;
	cv_signal(&hotpatch_report_cv);
	mutex_exit(&hotpatch_report_lock);
	thread_join(hotpatch_report_did);
	cv_destroy(&hotpatch_report_cv);
	mutex_destroy(&hotpatch_report_lock);
}
