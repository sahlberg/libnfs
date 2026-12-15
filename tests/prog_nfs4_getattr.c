/*
 * Test for nfs4_getattr(): request TYPE, CHANGE and SIZE, or the comma
 * separated attributes given, for a path and print the decoded values for
 * test_0207_nfs4_getattr.sh to check.
 */

#define _FILE_OFFSET_BITS 64
#define _GNU_SOURCE

#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "libnfs.h"
#include "../nfs4/libnfs-raw-nfs4.h"

void usage(void)
{
	fprintf(stderr, "Usage: prog_nfs4_getattr <url> <cwd> <path> "
		"[type,change,size,owner]\n");
	exit(1);
}

static int attr_is_set(const struct fattr4 *attrs, int attr)
{
	if ((uint32_t)attr / 32 >= attrs->attrmask.bitmap4_len) {
		return 0;
	}
	return !!(attrs->attrmask.bitmap4_val[attr / 32] &
		  (1U << (attr % 32)));
}

static uint32_t get_u32(const char **buf, int *len)
{
	uint32_t val;

	if (*len < 4) {
		fprintf(stderr, "Short fattr4\n");
		exit(1);
	}
	memcpy(&val, *buf, 4);
	*buf += 4;
	*len -= 4;
	return ntohl(val);
}

static uint64_t get_u64(const char **buf, int *len)
{
	uint64_t hi = get_u32(buf, len);

	return (hi << 32) | get_u32(buf, len);
}

/*
 * Decode only what we can ask for: TYPE, CHANGE, SIZE and OWNER. They are
 * attributes 1, 3, 4 and 36, and the server returns them in that order.
 */
static void print_attrs(const struct fattr4 *attrs)
{
	const char *buf = attrs->attr_vals.attrlist4_val;
	int len = attrs->attr_vals.attrlist4_len;

	if (attr_is_set(attrs, FATTR4_TYPE)) {
		printf("type:%u\n", get_u32(&buf, &len));
	}
	if (attr_is_set(attrs, FATTR4_CHANGE)) {
		get_u64(&buf, &len);
		printf("change:present\n");
	}
	if (attr_is_set(attrs, FATTR4_SIZE)) {
		printf("size:%" PRIu64 "\n", get_u64(&buf, &len));
	}
	if (attr_is_set(attrs, FATTR4_OWNER)) {
		uint32_t slen = get_u32(&buf, &len);
		uint32_t pad = (4 - (slen & 3)) & 3;

		if (slen > (uint32_t)len || pad > (uint32_t)len - slen) {
			fprintf(stderr, "Short fattr4\n");
			exit(1);
		}
		printf("owner:%.*s\n", (int)slen, buf);
		buf += slen + pad;
		len -= slen + pad;
	}
	if (len != 0) {
		fprintf(stderr, "%d bytes left over in fattr4\n", len);
		exit(1);
	}
}

int main(int argc, char *argv[])
{
	struct nfs_context *nfs = NULL;
	struct nfs_url *url = NULL;
	struct fattr4 attrs;
	uint32_t bitmap[2] = { 0, 0 };
	char *attr, *list;
	int ret = 0;

	if (argc != 4 && argc != 5) {
		usage();
	}

	list = strdup(argc == 5 ? argv[4] : "type,change,size");
	if (list == NULL) {
		exit(1);
	}
	for (attr = strtok(list, ","); attr; attr = strtok(NULL, ",")) {
		int a;

		if (!strcmp(attr, "type")) {
			a = FATTR4_TYPE;
		} else if (!strcmp(attr, "change")) {
			a = FATTR4_CHANGE;
		} else if (!strcmp(attr, "size")) {
			a = FATTR4_SIZE;
		} else if (!strcmp(attr, "owner")) {
			a = FATTR4_OWNER;
		} else {
			usage();
		}
		bitmap[a / 32] |= 1U << (a % 32);
	}
	free(list);

	nfs = nfs_init_context();
	if (nfs == NULL) {
		printf("failed to init context\n");
		exit(1);
	}

	nfs_set_timeout(nfs, 300);

	url = nfs_parse_url_full(nfs, argv[1]);
	if (url == NULL) {
		fprintf(stderr, "%s\n", nfs_get_error(nfs));
		exit(1);
	}

	if (nfs_mount(nfs, url->server, url->path) != 0) {
		fprintf(stderr, "Failed to mount nfs share : %s\n",
			nfs_get_error(nfs));
		ret = 1;
		goto finished;
	}

	if (nfs_chdir(nfs, argv[2]) != 0) {
		fprintf(stderr, "Failed to chdir to \"%s\" : %s\n",
			argv[2], nfs_get_error(nfs));
		ret = 1;
		goto finished;
	}

	if (nfs4_getattr(nfs, argv[3], bitmap, 2, &attrs)) {
		fprintf(stderr, "Failed to getattr file : %s\n",
			nfs_get_error(nfs));
		ret = 1;
		goto finished;
	}
	print_attrs(&attrs);
	nfs4_free_fattr4(&attrs);

finished:
	nfs_destroy_url(url);
	nfs_destroy_context(nfs);

	return ret;
}
