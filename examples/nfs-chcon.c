/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) by Ronnie Sahlberg <ronniesahlberg@gmail.com> 2026

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program; if not, see <http://www.gnu.org/licenses/>.
*/

#define _FILE_OFFSET_BITS 64
#define _GNU_SOURCE

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifdef AROS
#include "aros_compat.h"
#endif

#ifdef WIN32
#include <win32/win32_compat.h>
#pragma comment(lib, "ws2_32.lib")
WSADATA wsaData;
#else
#include <string.h>
#endif

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include "libnfs.h"

/*
 * Set the NFSv4.2 security label, such as an SELinux context, of a file.
 * The server must export the file system with labels (the Linux export option
 * security_label).
 */
void print_usage(void)
{
	fprintf(stderr, "Usage: nfs-chcon <context> <url>\n"
		"Example: nfs-chcon system_u:object_r:httpd_sys_content_t:s0 "
		"'nfs://server/export/file?version=4.2'\n");
}

int main(int argc, char *argv[])
{
	int ret = 1;
	struct nfs_context *nfs = NULL;
	struct nfsfh *nfsfh = NULL;
	struct nfs_url *url = NULL;

#ifdef WIN32
	if (WSAStartup(MAKEWORD(2,2), &wsaData) != 0) {
		printf("Failed to start Winsock2\n");
		exit(10);
	}
#endif

#ifdef AROS
	aros_init_socket();
#endif

	if (argc != 3) {
		print_usage();
		goto finished;
	}

	nfs = nfs_init_context();
	if (nfs == NULL) {
		fprintf(stderr, "failed to init context\n");
		goto finished;
	}

	url = nfs_parse_url_full(nfs, argv[2]);
	if (url == NULL) {
		fprintf(stderr, "%s\n", nfs_get_error(nfs));
		goto finished;
	}

	if (nfs_mount(nfs, url->server, url->path) != 0) {
		fprintf(stderr, "Failed to mount nfs share : %s\n",
			nfs_get_error(nfs));
		goto finished;
	}

	/* The label is set through an open file; read access is enough */
	if (nfs_open(nfs, url->file, O_RDONLY, &nfsfh) != 0) {
		fprintf(stderr, "Failed to open %s : %s\n", url->file,
			nfs_get_error(nfs));
		goto finished;
	}

	if (nfs4_fset_sec_label(nfs, nfsfh, argv[1]) != 0) {
		fprintf(stderr, "Failed to set the label of %s : %s\n",
			url->file, nfs_get_error(nfs));
		goto finished;
	}
	ret = 0;

finished:
	if (nfsfh != NULL) {
		nfs_close(nfs, nfsfh);
	}
	if (url != NULL) {
		nfs_destroy_url(url);
	}
	if (nfs != NULL) {
		nfs_destroy_context(nfs);
	}
	return ret;
}
