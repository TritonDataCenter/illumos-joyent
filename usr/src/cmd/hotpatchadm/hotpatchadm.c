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
 * Load, unload, list, show, enable, disable, settle and tag kernel hot
 * patches.
 */

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <ofmt.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/modctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/hotpatch.h>

#define	HOTPATCH_LIST_FIELDS	\
	"name,module,id,funcs,state,reports,lastreport,pause"

/* Room for a time or a pause, as fmt_time() and fmt_pause() write them. */
#define	HOTPATCH_FMTLEN		32

/* How long unload keeps disabling a draining patch, and how often. */
#define	HOTPATCH_DRAIN_SECS	30
#define	HOTPATCH_DRAIN_INTERVAL	1

typedef enum hotpatch_field {
	HOTPATCH_FIELD_NAME,
	HOTPATCH_FIELD_MODULE,
	HOTPATCH_FIELD_ID,
	HOTPATCH_FIELD_FUNCS,
	HOTPATCH_FIELD_STATE,
	HOTPATCH_FIELD_REPORTS,
	HOTPATCH_FIELD_LASTREPORT,
	HOTPATCH_FIELD_PAUSE
} hotpatch_field_t;

static const char *
state_name(const hotpatch_info_t *hpi)
{
	switch (hpi->hpi_state) {
	case HOTPATCH_STATE_DISABLED:
		return ("disabled");
	case HOTPATCH_STATE_ENABLED:
		return ((hpi->hpi_flags & HOTPATCH_INFO_SETTLED) != 0 ?
		    "enabled" : "redirected");
	case HOTPATCH_STATE_DRAINING:
		return ("draining");
	default:
		return ("?");
	}
}

static void __NORETURN
usage(FILE *fp, int status)
{
	(void) fprintf(fp,
	    "Usage:\n"
	    "\thotpatchadm load [-p] <file>\n"
	    "\thotpatchadm unload [-f] <patch>\n"
	    "\thotpatchadm list [-H] [-o field[,...] [-p]]\n"
	    "\thotpatchadm show <patch>\n"
	    "\thotpatchadm enable <patch>\n"
	    "\thotpatchadm disable [-f] <patch>\n"
	    "\thotpatchadm settle <patch>\n"
	    "\thotpatchadm tag <patch> <text>\n");
	exit(status);
}

static int
hotpatch_open(int oflag)
{
	int fd;

	if ((fd = open(HOTPATCH_DEV, oflag)) < 0)
		err(EXIT_FAILURE, "failed to open %s", HOTPATCH_DEV);
	return (fd);
}

static void
set_name(char *buf, const char *name)
{
	if (strlcpy(buf, name, HOTPATCH_NAMELEN) >= HOTPATCH_NAMELEN)
		errx(EXIT_FAILURE, "patch name too long: %s", name);
}

/* The list can grow between calls, so ask again until it fits. */
static hotpatch_info_t *
fetch_list(int fd, uint32_t *countp)
{
	hotpatch_list_t hpl;
	hotpatch_info_t *info = NULL;
	uint32_t want = 0;

	bzero(&hpl, sizeof (hpl));
	for (;;) {
		if (ioctl(fd, HOTPATCH_IOC_LIST, &hpl) != 0)
			err(EXIT_FAILURE, "failed to list hot patches");
		if (hpl.hpl_count <= want)
			break;

		want = hpl.hpl_count;
		free(info);
		if ((info = calloc(want, sizeof (hotpatch_info_t))) == NULL)
			err(EXIT_FAILURE, "failed to allocate memory");
		hpl.hpl_info = (uint64_t)(uintptr_t)info;
	}

	*countp = hpl.hpl_count;
	return (info);
}

static void
fmt_time(int64_t t, char *buf, size_t len)
{
	time_t tt = (time_t)t;
	struct tm tm;

	if (t == 0 || gmtime_r(&tt, &tm) == NULL ||
	    strftime(buf, len, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0) {
		(void) strlcpy(buf, "-", len);
	}
}

static void
fmt_pause(uint64_t ns, char *buf, size_t len)
{
	const uint64_t ns_per_ms = NANOSEC / MILLISEC;
	const uint64_t ns_per_us = NANOSEC / MICROSEC;

	if (ns == 0) {
		(void) strlcpy(buf, "-", len);
	} else {
		(void) snprintf(buf, len, "%" PRIu64 ".%03" PRIu64 "ms",
		    ns / ns_per_ms, ns % ns_per_ms / ns_per_us);
	}
}

static boolean_t
list_cb(ofmt_arg_t *ofarg, char *buf, uint_t len)
{
	const hotpatch_info_t *hpi = ofarg->ofmt_cbarg;

	switch (ofarg->ofmt_id) {
	case HOTPATCH_FIELD_NAME:
		(void) strlcpy(buf, hpi->hpi_name, len);
		break;
	case HOTPATCH_FIELD_MODULE:
		(void) strlcpy(buf, hpi->hpi_module, len);
		break;
	case HOTPATCH_FIELD_ID:
		(void) snprintf(buf, len, "%d", hpi->hpi_modid);
		break;
	case HOTPATCH_FIELD_FUNCS:
		(void) snprintf(buf, len, "%u", hpi->hpi_nfuncs);
		break;
	case HOTPATCH_FIELD_STATE:
		(void) strlcpy(buf, state_name(hpi), len);
		break;
	case HOTPATCH_FIELD_REPORTS:
		(void) snprintf(buf, len, "%" PRIu64, hpi->hpi_reports);
		break;
	case HOTPATCH_FIELD_LASTREPORT:
		fmt_time(hpi->hpi_last_report, buf, len);
		break;
	case HOTPATCH_FIELD_PAUSE:
		fmt_pause(hpi->hpi_pause_last, buf, len);
		break;
	default:
		return (B_FALSE);
	}
	return (B_TRUE);
}

static const ofmt_field_t list_fields[] = {
	{ "NAME", 25, HOTPATCH_FIELD_NAME, list_cb },
	{ "MODULE", 19, HOTPATCH_FIELD_MODULE, list_cb },
	{ "ID", 6, HOTPATCH_FIELD_ID, list_cb },
	{ "FUNCS", 6, HOTPATCH_FIELD_FUNCS, list_cb },
	{ "STATE", 11, HOTPATCH_FIELD_STATE, list_cb },
	{ "REPORTS", 8, HOTPATCH_FIELD_REPORTS, list_cb },
	{ "LASTREPORT", 21, HOTPATCH_FIELD_LASTREPORT, list_cb },
	{ "PAUSE", 12, HOTPATCH_FIELD_PAUSE, list_cb },
	{ NULL, 0, 0, NULL }
};

static void
ofmt_errx(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	verrx(EXIT_FAILURE, fmt, ap);
}

static int
do_list(int argc, char *argv[])
{
	const char *fields = NULL;
	boolean_t parsable = B_FALSE;
	uint_t oflags = 0;
	ofmt_handle_t ofmt;
	ofmt_status_t oferr;
	hotpatch_info_t *info;
	uint32_t count;
	int c, fd;

	while ((c = getopt(argc, argv, "Ho:p")) != -1) {
		switch (c) {
		case 'H':
			oflags |= OFMT_NOHEADER;
			break;
		case 'o':
			fields = optarg;
			break;
		case 'p':
			parsable = B_TRUE;
			oflags |= OFMT_PARSABLE;
			break;
		default:
			usage(stderr, EXIT_FAILURE);
		}
	}
	if (optind != argc)
		usage(stderr, EXIT_FAILURE);
	/* -p has no default fields, so ofmt_check() reports the missing -o. */
	if (fields == NULL && !parsable)
		fields = HOTPATCH_LIST_FIELDS;

	oferr = ofmt_open(fields, list_fields, oflags, 0, &ofmt);
	ofmt_check(oferr, parsable, ofmt, ofmt_errx, warnx);

	fd = hotpatch_open(O_RDONLY);
	info = fetch_list(fd, &count);
	(void) close(fd);

	for (uint32_t i = 0; i < count; i++)
		ofmt_print(ofmt, &info[i]);

	ofmt_close(ofmt);
	free(info);
	return (EXIT_SUCCESS);
}

static boolean_t
find_patch(int fd, const char *name, hotpatch_info_t *hpi)
{
	hotpatch_info_t *info;
	uint32_t count;
	boolean_t found = B_FALSE;

	info = fetch_list(fd, &count);
	for (uint32_t i = 0; i < count && !found; i++) {
		if (strcmp(info[i].hpi_name, name) == 0) {
			*hpi = info[i];
			found = B_TRUE;
		}
	}
	free(info);
	return (found);
}

static int
do_show(int argc, char *argv[])
{
	hotpatch_funcs_t hfl;
	hotpatch_finfo_t *fi = NULL;
	hotpatch_info_t hpi;
	char when[HOTPATCH_FMTLEN], pause[HOTPATCH_FMTLEN];
	char max[HOTPATCH_FMTLEN];
	uint32_t want = 0;
	int fd;

	if (argc != 2)
		usage(stderr, EXIT_FAILURE);
	fd = hotpatch_open(O_RDONLY);

	bzero(&hfl, sizeof (hfl));
	set_name(hfl.hfl_patch, argv[1]);
	for (;;) {
		if (ioctl(fd, HOTPATCH_IOC_FUNCS, &hfl) != 0) {
			if (errno == ENOENT) {
				errx(EXIT_FAILURE, "no such patch: %s",
				    argv[1]);
			}
			err(EXIT_FAILURE, "failed to list %s's functions",
			    argv[1]);
		}
		if (hfl.hfl_count <= want)
			break;

		want = hfl.hfl_count;
		free(fi);
		if ((fi = calloc(want, sizeof (hotpatch_finfo_t))) == NULL)
			err(EXIT_FAILURE, "failed to allocate memory");
		hfl.hfl_info = (uint64_t)(uintptr_t)fi;
	}
	(void) close(fd);
	hpi = hfl.hfl_hpi;

	fmt_time(hpi.hpi_last_report, when, sizeof (when));
	fmt_pause(hpi.hpi_pause_last, pause, sizeof (pause));
	fmt_pause(hpi.hpi_pause_max, max, sizeof (max));
	(void) printf("%s (module %s, id %d)\n", hpi.hpi_name,
	    hpi.hpi_module, hpi.hpi_modid);
	(void) printf("  state:        %s%s\n", state_name(&hpi),
	    (hpi.hpi_flags & HOTPATCH_INFO_NO_REVERT) != 0 ?
	    ", can't be disabled" : "");
	(void) printf("  platform:     %s\n",
	    hpi.hpi_platform[0] != '\0' ? hpi.hpi_platform : "-");
	(void) printf("  verified:     %s\n",
	    (hpi.hpi_flags & HOTPATCH_INFO_VERIFIED) != 0 ?
	    "targets matched their records" : "no records");
	(void) printf("  qualified:    %s\n",
	    hpi.hpi_qual[0] != '\0' ? hpi.hpi_qual : "-");
	(void) printf("  installed as: %s\n", hpi.hpi_tag[0] != '\0' ?
	    hpi.hpi_tag : "-");
	(void) printf("  reports:      %" PRIu64 ", last %s\n",
	    hpi.hpi_reports, when);
	(void) printf("  pauses:       last %s, longest %s\n", pause, max);
	for (uint32_t i = 0; i < hfl.hfl_count; i++) {
		(void) printf("  %s`%s", fi[i].hfi_module, fi[i].hfi_name);
		if (fi[i].hfi_sympos != 0)
			(void) printf(":%u", fi[i].hfi_sympos);
		(void) printf(" (%" PRIu64 " bytes) %s\n", fi[i].hfi_size,
		    (fi[i].hfi_flags & HOTPATCH_FI_ENTRY) != 0 ?
		    "entry" : "idle");
		if (fi[i].hfi_why[0] != '\0')
			(void) printf("    %s\n", fi[i].hfi_why);
	}
	free(fi);
	return (EXIT_SUCCESS);
}

static int
do_tag(int argc, char *argv[])
{
	hotpatch_tag_t htg;
	int fd;

	if (argc != 3)
		usage(stderr, EXIT_FAILURE);
	bzero(&htg, sizeof (htg));
	set_name(htg.htg_name, argv[1]);
	if (strlcpy(htg.htg_tag, argv[2], sizeof (htg.htg_tag)) >=
	    sizeof (htg.htg_tag)) {
		errx(EXIT_FAILURE, "tag too long: %s", argv[2]);
	}
	fd = hotpatch_open(O_RDWR);
	if (ioctl(fd, HOTPATCH_IOC_TAG, &htg) != 0)
		err(EXIT_FAILURE, "failed to tag %s", argv[1]);
	(void) close(fd);
	return (EXIT_SUCCESS);
}

/*
 * The errors that switching a patch can fail with, from an ioctl or from the
 * patch module's _init.
 */
static void __NORETURN
switch_failed(const char *verb, const char *name, int error)
{
	switch (error) {
	case EBUSY:
		errx(EXIT_FAILURE, "failed to %s %s: a thread is in the "
		    "affected code, or another patch replaces the same "
		    "function", verb, name);
	case EAGAIN:
		errx(EXIT_FAILURE, "failed to %s %s: another patch is being "
		    "changed, or a CPU was in a high-level interrupt handler; "
		    "try again", verb, name);
	case E2BIG:
		errx(EXIT_FAILURE, "failed to %s %s: the time allowed for "
		    "checking thread stacks ran out", verb, name);
	default:
		errc(EXIT_FAILURE, error, "failed to %s %s", verb, name);
	}
}

/*
 * Say why an enable, disable or settle failed. The caller passes errno in,
 * since the calls made here to find out more can overwrite it.
 */
static void __NORETURN
set_failed(int fd, int cmd, const char *verb, const char *name, int error)
{
	hotpatch_info_t hpi;
	char when[HOTPATCH_FMTLEN] = "?";

	switch (error) {
	case ECANCELED:
		if (find_patch(fd, name, &hpi))
			fmt_time(hpi.hpi_last_report, when, sizeof (when));
		errx(EXIT_FAILURE, "%s last reported an attempt to reach the "
		    "bug it fixes at %s; disabling it now may re-expose a live "
		    "attack (use -f to disable anyway)", name, when);
	case EPERM:
		if (cmd == HOTPATCH_IOC_DISABLE) {
			errx(EXIT_FAILURE, "%s can't be disabled: it was built "
			    "to be removed only by rebooting", name);
		}
		break;
	case EBUSY:
		if (cmd == HOTPATCH_IOC_SETTLE) {
			errx(EXIT_FAILURE, "%s isn't settled: a thread is "
			    "still running the code it replaced", name);
		}
		if (cmd == HOTPATCH_IOC_DISABLE &&
		    find_patch(fd, name, &hpi) &&
		    hpi.hpi_state == HOTPATCH_STATE_DRAINING) {
			errx(EXIT_FAILURE, "%s is disabled but still draining: "
			    "threads are running its code", name);
		}
		break;
	}
	switch_failed(verb, name, error);
}

/*
 * The IDs of the installed modules, in ascending order, as modinfo(8) walks
 * them.
 */
static int *
installed_ids(uint_t *np)
{
	struct modinfo mi;
	int *ids = NULL;
	uint_t n = 0, max = 0;

	bzero(&mi, sizeof (mi));
	mi.mi_id = mi.mi_nextid = -1;
	mi.mi_info = MI_INFO_ALL | MI_INFO_NOBASE;
	while (modctl(MODINFO, mi.mi_id, &mi) == 0) {
		if (n == max) {
			max = max == 0 ? 512 : max * 2;
			if ((ids = reallocarray(ids, max, sizeof (int))) ==
			    NULL) {
				err(EXIT_FAILURE, "failed to allocate memory");
			}
		}
		ids[n++] = mi.mi_id;
	}
	*np = n;
	return (ids);
}

static boolean_t
id_in(const int *ids, uint_t n, int id)
{
	for (uint_t i = 0; i < n; i++) {
		if (ids[i] == id)
			return (B_TRUE);
	}
	return (B_FALSE);
}

/*
 * A refused patch fails its module's _init with the error from
 * hotpatch_register(), and modctl() returns that error. The kernel logs the
 * reason.
 */
static void __NORETURN
load_failed(const char *file, int error)
{
	switch (error) {
	case EPERM:
		errx(EXIT_FAILURE, "failed to load %s: the patch replaces a "
		    "function that can't be patched; the kernel log has the "
		    "reason", file);
	case ENOTSUP:
		errx(EXIT_FAILURE, "failed to load %s: the patch was refused: "
		    "it isn't built for this platform, or the code it replaces "
		    "doesn't match its records or qualification; the kernel "
		    "log has the reason", file);
	case ENOENT:
		errx(EXIT_FAILURE, "failed to load %s: it, or a module or "
		    "function it needs, wasn't found", file);
	case EEXIST:
		errx(EXIT_FAILURE, "failed to load %s: a patch of the same "
		    "name is already loaded", file);
	case EINVAL:
		errx(EXIT_FAILURE, "failed to load %s: it isn't a valid "
		    "module, or its patch is malformed; the kernel log has the "
		    "reason", file);
	default:
		switch_failed("load", file, error);
	}
}

static int
do_load(int argc, char *argv[])
{
	char path[MAXPATHLEN], cwd[MAXPATHLEN];
	boolean_t use_path = B_FALSE, found = B_FALSE;
	hotpatch_info_t *info;
	struct stat st;
	uint_t nids;
	uint32_t count;
	int *ids, c, fd, id;

	while ((c = getopt(argc, argv, "p")) != -1) {
		switch (c) {
		case 'p':
			use_path = B_TRUE;
			break;
		default:
			usage(stderr, EXIT_FAILURE);
		}
	}
	if (optind != argc - 1)
		usage(stderr, EXIT_FAILURE);

	if (use_path || argv[optind][0] == '/') {
		if (strlcpy(path, argv[optind], sizeof (path)) >=
		    sizeof (path)) {
			errx(EXIT_FAILURE, "path too long: %s", argv[optind]);
		}
	} else {
		if (getcwd(cwd, sizeof (cwd)) == NULL) {
			err(EXIT_FAILURE, "failed to get the current "
			    "directory");
		}
		if (snprintf(path, sizeof (path), "%s/%s", cwd,
		    argv[optind]) >= sizeof (path)) {
			errx(EXIT_FAILURE, "path too long: %s", argv[optind]);
		}
	}
	if (!use_path && stat(path, &st) != 0)
		err(EXIT_FAILURE, "%s", path);

	/* Fails early without privileges, and loads the driver. */
	fd = hotpatch_open(O_RDONLY);

	ids = installed_ids(&nids);
	if (modctl(MODLOAD, use_path ? 1 : 0, path, &id) != 0)
		load_failed(argv[optind], errno);

	info = fetch_list(fd, &count);
	(void) close(fd);
	for (uint32_t i = 0; i < count; i++) {
		if (info[i].hpi_modid == id) {
			(void) printf("%s\n", info[i].hpi_name);
			found = B_TRUE;
		}
	}
	free(info);

	if (!found) {
		/* Only a module this command loaded is unloaded again. */
		if (id_in(ids, nids, id)) {
			errx(EXIT_FAILURE, "%s is already loaded (id %d), and "
			    "has no hot patch", argv[optind], id);
		}
		if (modctl(MODUNLOAD, id) != 0) {
			err(EXIT_FAILURE, "%s registered no hot patch, and "
			    "unloading it (id %d) failed", argv[optind], id);
		}
		errx(EXIT_FAILURE, "%s registered no hot patch, so it was "
		    "unloaded", argv[optind]);
	}
	free(ids);
	return (EXIT_SUCCESS);
}

/*
 * Disable the patch, and keep disabling it while it drains, so that its
 * module can be unloaded.
 */
static void
unload_disable(int fd, hotpatch_name_t *hpn, const char *name)
{
	hrtime_t deadline = gethrtime() +
	    (hrtime_t)HOTPATCH_DRAIN_SECS * NANOSEC;
	hotpatch_info_t hpi;

	for (;;) {
		if (!find_patch(fd, name, &hpi))
			errx(EXIT_FAILURE, "no such patch: %s", name);
		if (hpi.hpi_state == HOTPATCH_STATE_DISABLED)
			return;
		if (ioctl(fd, HOTPATCH_IOC_DISABLE, hpn) != 0 &&
		    hpi.hpi_state == HOTPATCH_STATE_ENABLED &&
		    errno != EAGAIN) {
			set_failed(fd, HOTPATCH_IOC_DISABLE, "unload", name,
			    errno);
		}
		if (find_patch(fd, name, &hpi) &&
		    hpi.hpi_state == HOTPATCH_STATE_DISABLED) {
			return;
		}
		if (gethrtime() >= deadline) {
			if (hpi.hpi_state == HOTPATCH_STATE_ENABLED) {
				set_failed(fd, HOTPATCH_IOC_DISABLE, "unload",
				    name, EAGAIN);
			}
			errx(EXIT_FAILURE, "%s is disabled but still "
			    "draining after %d seconds: threads are running "
			    "its code; run unload again later", name,
			    HOTPATCH_DRAIN_SECS);
		}
		(void) sleep(HOTPATCH_DRAIN_INTERVAL);
	}
}

static int
do_unload(int argc, char *argv[])
{
	hotpatch_info_t *info;
	hotpatch_name_t hpn;
	const char *name;
	uint32_t count;
	int c, fd, id = -1;

	bzero(&hpn, sizeof (hpn));
	while ((c = getopt(argc, argv, "f")) != -1) {
		switch (c) {
		case 'f':
			hpn.hpn_flags |= HOTPATCH_SET_FORCE;
			break;
		default:
			usage(stderr, EXIT_FAILURE);
		}
	}
	if (optind != argc - 1)
		usage(stderr, EXIT_FAILURE);
	name = argv[optind];
	set_name(hpn.hpn_name, name);

	fd = hotpatch_open(O_RDWR);
	info = fetch_list(fd, &count);
	for (uint32_t i = 0; i < count && id == -1; i++) {
		if (strcmp(info[i].hpi_name, name) == 0)
			id = info[i].hpi_modid;
	}
	if (id == -1)
		errx(EXIT_FAILURE, "no such patch: %s", name);

	/* The module can't be unloaded while it has another patch in use. */
	for (uint32_t i = 0; i < count; i++) {
		if (info[i].hpi_modid == id &&
		    strcmp(info[i].hpi_name, name) != 0 &&
		    info[i].hpi_state != HOTPATCH_STATE_DISABLED) {
			errx(EXIT_FAILURE, "%s's module %s also has patch %s, "
			    "which is %s; unload that first", name,
			    info[i].hpi_module, info[i].hpi_name,
			    state_name(&info[i]));
		}
	}
	free(info);

	unload_disable(fd, &hpn, name);
	(void) close(fd);

	if (modctl(MODUNLOAD, id) != 0) {
		if (errno == EBUSY) {
			errx(EXIT_FAILURE, "%s is disabled, but its module (id "
			    "%d) is busy and wasn't unloaded", name, id);
		}
		err(EXIT_FAILURE, "%s is disabled, but unloading its module "
		    "(id %d) failed", name, id);
	}
	return (EXIT_SUCCESS);
}

static int
do_set(int argc, char *argv[], int cmd, const char *verb)
{
	hotpatch_name_t hpn;
	const char *name;
	int c, fd;

	bzero(&hpn, sizeof (hpn));
	while ((c = getopt(argc, argv, "f")) != -1) {
		switch (c) {
		case 'f':
			if (cmd != HOTPATCH_IOC_DISABLE)
				usage(stderr, EXIT_FAILURE);
			hpn.hpn_flags |= HOTPATCH_SET_FORCE;
			break;
		default:
			usage(stderr, EXIT_FAILURE);
		}
	}
	if (optind != argc - 1)
		usage(stderr, EXIT_FAILURE);
	name = argv[optind];
	set_name(hpn.hpn_name, name);

	fd = hotpatch_open(O_RDWR);
	if (ioctl(fd, cmd, &hpn) != 0)
		set_failed(fd, cmd, verb, name, errno);
	(void) close(fd);
	return (EXIT_SUCCESS);
}

int
main(int argc, char *argv[])
{
	if (argc < 2)
		usage(stderr, EXIT_FAILURE);

	argc--;
	argv++;
	if (strcmp(argv[0], "load") == 0)
		return (do_load(argc, argv));
	if (strcmp(argv[0], "unload") == 0)
		return (do_unload(argc, argv));
	if (strcmp(argv[0], "list") == 0)
		return (do_list(argc, argv));
	if (strcmp(argv[0], "show") == 0)
		return (do_show(argc, argv));
	if (strcmp(argv[0], "tag") == 0)
		return (do_tag(argc, argv));
	if (strcmp(argv[0], "enable") == 0)
		return (do_set(argc, argv, HOTPATCH_IOC_ENABLE, "enable"));
	if (strcmp(argv[0], "disable") == 0)
		return (do_set(argc, argv, HOTPATCH_IOC_DISABLE, "disable"));
	if (strcmp(argv[0], "settle") == 0)
		return (do_set(argc, argv, HOTPATCH_IOC_SETTLE, "settle"));
	if (strcmp(argv[0], "help") == 0 || strcmp(argv[0], "-h") == 0)
		usage(stdout, EXIT_SUCCESS);

	warnx("unknown subcommand: %s", argv[0]);
	usage(stderr, EXIT_FAILURE);
}
