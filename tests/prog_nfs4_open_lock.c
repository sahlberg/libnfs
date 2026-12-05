/*
 * Open a file for reading and writing, and write to it or lock it, for
 * test_0472_nfs4_open_lock.sh.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libnfs.h"

static struct nfs_context *nfs;

static void check(int ret, const char *what)
{
	if (ret < 0) {
		fprintf(stderr, "%s: %s: %s\n", what, strerror(-ret),
			nfs_get_error(nfs));
		exit(1);
	}
}

static void set_lock(struct nfsfh *fh, int type, const char *what)
{
	struct nfs4_flock fl;

	memset(&fl, 0, sizeof(fl));
	fl.l_type = type;
	fl.l_whence = SEEK_SET;
	check(nfs_fcntl(nfs, fh, NFS4_F_SETLK, &fl), what);
}

int main(int argc, char *argv[])
{
	struct nfs_url *url;
	struct nfsfh *fh;
	int flags = O_RDWR;

	if (argc != 4) {
		fprintf(stderr, "Usage: prog_nfs4_open_lock <url> <path> "
			"<write|create|lock>\n");
		return 1;
	}
	if (!strcmp(argv[3], "create")) {
		flags |= O_CREAT;
	}

	nfs = nfs_init_context();
	if (nfs == NULL) {
		fprintf(stderr, "failed to init context\n");
		return 1;
	}
	url = nfs_parse_url_full(nfs, argv[1]);
	if (url == NULL) {
		fprintf(stderr, "%s\n", nfs_get_error(nfs));
		return 1;
	}
	check(nfs_mount(nfs, url->server, url->path), "mount");
	check(nfs_open2(nfs, argv[2], flags, 0444, &fh), "open");

	if (!strcmp(argv[3], "lock")) {
		/* A length of 0 is to the end of the file */
		set_lock(fh, F_WRLCK, "fcntl lock");
		set_lock(fh, F_UNLCK, "fcntl unlock");
		check(nfs_lockf(nfs, fh, NFS4_F_LOCK, 0), "lockf lock");
		check(nfs_lockf(nfs, fh, NFS4_F_TEST, 0), "lockf test");
		check(nfs_lockf(nfs, fh, NFS4_F_ULOCK, 0), "lockf unlock");
	} else {
		check(nfs_pwrite(nfs, fh, "test", 4, 0), "write");
	}

	check(nfs_close(nfs, fh), "close");
	nfs_destroy_url(url);
	nfs_destroy_context(nfs);
	return 0;
}
