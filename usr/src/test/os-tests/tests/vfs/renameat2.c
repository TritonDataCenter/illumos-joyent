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
 * Tests for renameat2(2).  They run in a new directory below /var/tmp, or
 * below the directory given as an argument, which has to be on ZFS.
 */

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;
static int dfd;

static void
check(bool ok, const char *name)
{
	(void) printf("TEST %s: %s\n", ok ? "PASSED" : "FAILED", name);
	if (!ok)
		failures++;
}

static void
mkfile(const char *path)
{
	int fd = openat(dfd, path, O_CREAT | O_EXCL | O_WRONLY, 0644);

	if (fd < 0 || close(fd) != 0)
		err(EXIT_FAILURE, "failed to create %s", path);
}

static void
mkdirp(const char *path)
{
	if (mkdirat(dfd, path, 0755) != 0)
		err(EXIT_FAILURE, "failed to create directory %s", path);
}

static struct stat
st(const char *path)
{
	struct stat sb;

	if (fstatat(dfd, path, &sb, AT_SYMLINK_NOFOLLOW) != 0)
		err(EXIT_FAILURE, "failed to stat %s", path);
	return (sb);
}

static bool
fails(const char *from, const char *to, unsigned int flags, int error)
{
	errno = 0;
	if (renameat2(dfd, from, dfd, to, flags) == 0) {
		warnx("%s -> %s, flags 0x%x: succeeded, expected %s", from, to,
		    flags, strerror(error));
		return (false);
	}
	if (errno != error) {
		warn("%s -> %s, flags 0x%x: expected %s, got", from, to, flags,
		    strerror(error));
		return (false);
	}
	return (true);
}

/*
 * Exchange the two and check that each name now has the other's inode, and
 * that the link counts of both files and both parents add up.
 */
static void
exchange(const char *a, const char *adir, const char *b, const char *bdir,
    const char *name)
{
	struct stat a0 = st(a), b0 = st(b), ad0 = st(adir), bd0 = st(bdir);
	struct stat a1, b1, ad1, bd1;
	int move = 0;

	if (renameat2(dfd, a, dfd, b, RENAME_EXCHANGE) != 0) {
		warn("%s <-> %s", a, b);
		check(false, name);
		return;
	}

	a1 = st(a);
	b1 = st(b);
	ad1 = st(adir);
	bd1 = st(bdir);

	/* A directory that changes parents takes its ".." link along. */
	if (ad0.st_ino != bd0.st_ino)
		move = !!S_ISDIR(b0.st_mode) - !!S_ISDIR(a0.st_mode);

	check(a1.st_ino == b0.st_ino && b1.st_ino == a0.st_ino &&
	    a1.st_nlink == b0.st_nlink && b1.st_nlink == a0.st_nlink &&
	    (int)ad1.st_nlink == (int)ad0.st_nlink + move &&
	    (int)bd1.st_nlink == (int)bd0.st_nlink - move &&
	    ad1.st_size == ad0.st_size && bd1.st_size == bd0.st_size, name);
}

static void
test_tmpfs(void)
{
	char a[] = "/tmp/renameat2.a.XXXXXX", b[] = "/tmp/renameat2.b.XXXXXX";
	struct statvfs vfs;
	struct stat a0, b0, a1, b1;
	int afd, bfd;

	if (statvfs("/tmp", &vfs) != 0 ||
	    strcmp(vfs.f_basetype, "tmpfs") != 0) {
		(void) printf("TEST SKIPPED: /tmp is not tmpfs\n");
		return;
	}

	if ((afd = mkstemp(a)) < 0 || (bfd = mkstemp(b)) < 0)
		err(EXIT_FAILURE, "failed to create files in /tmp");
	if (fstat(afd, &a0) != 0 || fstat(bfd, &b0) != 0)
		err(EXIT_FAILURE, "failed to stat files in /tmp");

	check(fails(a, b, RENAME_EXCHANGE, EINVAL), "tmpfs: exchange");
	check(fails(a, b, RENAME_NOREPLACE, EINVAL), "tmpfs: noreplace");
	check(stat(a, &a1) == 0 && stat(b, &b1) == 0 &&
	    a0.st_ino == a1.st_ino && b0.st_ino == b1.st_ino,
	    "tmpfs: files are untouched");

	(void) close(afd);
	(void) close(bfd);
	(void) unlink(a);
	(void) unlink(b);
}

int
main(int argc, char *argv[])
{
	const char *base = argc > 1 ? argv[1] : "/var/tmp";
	char dir[PATH_MAX];
	struct statvfs vfs;
	struct stat sb;
	ino_t ino;

	(void) snprintf(dir, sizeof (dir), "%s/renameat2.XXXXXX", base);
	if (mkdtemp(dir) == NULL)
		err(EXIT_FAILURE, "failed to create a directory in %s", base);
	if ((dfd = open(dir, O_RDONLY)) < 0)
		err(EXIT_FAILURE, "failed to open %s", dir);
	if (fstatvfs(dfd, &vfs) != 0)
		err(EXIT_FAILURE, "failed to statvfs %s", dir);
	if (strcmp(vfs.f_basetype, "zfs") != 0) {
		(void) rmdir(dir);
		errx(EXIT_FAILURE, "%s is not on ZFS", base);
	}

	mkfile("f1");
	mkfile("f2");
	mkdirp("d1");
	mkdirp("d2");
	mkdirp("d1/sub");
	mkfile("d1/f");
	mkfile("d2/f");

	check(fails("f1", "f2", 4, EINVAL), "unknown flag");
	check(fails("f1", "f2", RENAME_NOREPLACE | RENAME_EXCHANGE, EINVAL),
	    "both flags");

	check(fails("f1", "f2", RENAME_NOREPLACE, EEXIST),
	    "noreplace: target exists");
	check(fails("f1", "f1", RENAME_NOREPLACE, EEXIST),
	    "noreplace: same name");
	ino = st("f1").st_ino;
	check(renameat2(dfd, "f1", dfd, "f3", RENAME_NOREPLACE) == 0 &&
	    st("f3").st_ino == ino &&
	    fstatat(dfd, "f1", &sb, 0) != 0 && errno == ENOENT,
	    "noreplace: new name");
	check(renameat2(dfd, "f3", dfd, "f1", 0) == 0 &&
	    st("f1").st_ino == ino, "no flags");

	if (linkat(dfd, "f1", dfd, "l1", 0) != 0)
		err(EXIT_FAILURE, "failed to link f1 to l1");
	check(fails("f1", "l1", RENAME_NOREPLACE, EEXIST) &&
	    st("f1").st_ino == ino && st("l1").st_ino == ino,
	    "noreplace: target is a link to the source");
	check(renameat2(dfd, "f1", dfd, "l1", RENAME_EXCHANGE) == 0 &&
	    st("f1").st_ino == ino && st("l1").st_ino == ino &&
	    st("f1").st_nlink == 2,
	    "exchange: target is a link to the source");
	(void) unlinkat(dfd, "l1", 0);

	check(fails("f1", "none", RENAME_EXCHANGE, ENOENT),
	    "exchange: no target");
	check(fails("none", "f1", RENAME_EXCHANGE, ENOENT),
	    "exchange: no source");
	check(renameat2(dfd, "f1", dfd, "f1", RENAME_EXCHANGE) == 0 &&
	    st("f1").st_ino == ino, "exchange: same name");

	exchange("f1", ".", "f2", ".", "exchange: files, same directory");
	exchange("d1/f", "d1", "d2/f", "d2",
	    "exchange: files, different directories");
	exchange("d1", ".", "d2", ".", "exchange: directories, same parent");
	exchange("d1", ".", "d2", ".", "exchange: directories, and back");
	exchange("f1", ".", "d1", ".", "exchange: file and directory");
	exchange("f1", ".", "d1", ".", "exchange: directory and file");
	exchange("d1/sub", "d1", "d2/f", "d2",
	    "exchange: directory and file, different directories");
	exchange("d1/sub", "d1", "d2/f", "d2",
	    "exchange: file and directory, different directories");

	check(fails("d1/sub", "d2", RENAME_EXCHANGE, EINVAL),
	    "exchange: directories, different parents");
	check(fails("d1", "d1/f", RENAME_EXCHANGE, EINVAL),
	    "exchange: source is an ancestor");
	check(fails("d1/f", "d1", RENAME_EXCHANGE, EINVAL),
	    "exchange: target is an ancestor");

	test_tmpfs();

	(void) unlinkat(dfd, "d1/f", 0);
	(void) unlinkat(dfd, "d2/f", 0);
	(void) unlinkat(dfd, "d1/sub", AT_REMOVEDIR);
	(void) unlinkat(dfd, "d1", AT_REMOVEDIR);
	(void) unlinkat(dfd, "d2", AT_REMOVEDIR);
	(void) unlinkat(dfd, "f1", 0);
	(void) unlinkat(dfd, "f2", 0);
	(void) close(dfd);
	if (rmdir(dir) != 0) {
		warn("failed to remove %s", dir);
		failures++;
	}

	if (failures != 0) {
		(void) printf("%d tests failed\n", failures);
		return (EXIT_FAILURE);
	}
	(void) printf("All tests passed\n");
	return (EXIT_SUCCESS);
}
