/* Normalizing a path, which the server can choose through a symlink. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#ifdef WIN32
int main(void) { return 77; }
#else
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-private.h"

/* A NULL result is an error. */
static const struct {
        const char *path, *result;
} paths[] = {
        { "/", "/" },
        { "//", "/" },
        { "/a", "/a" },
        { "//a///b//", "/a/b" },
        { "/./a/./b/.", "/a/b" },
        { "/a/../b", "/b" },
        { "/a/b/../../c", "/c" },
        { "/a/b/..", "/a" },
        { "/a/../", "/" },
        { "/a/..", "" },
        { "/.", "" },
        { "/./", "/" },
        { "/.a/..b/...", "/.a/..b/..." },
        { "", NULL },
        { "a", NULL },
        { "./a", NULL },
        { "/..", NULL },
        { "/../a", NULL },
        { "/a/../../b", NULL },
        { "/./..", NULL },
};

/* A READLINK reply has room for a target of up to 8 MB. */
#define SIZE (8 * 1000 * 1000)
static const char *parts[] = { "/", "/.", "/a/.." };

int main(void)
{
        struct nfs_context *nfs = nfs_init_context();
        char *buf = malloc(SIZE + sizeof("/b"));
        size_t i, len, pos;
        int ret, failed = 0;

        if (nfs == NULL || buf == NULL) {
                return 1;
        }
        for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
                strcpy(buf, paths[i].path);
                ret = nfs_normalize_path(nfs, buf);
                if (paths[i].result ? ret || strcmp(buf, paths[i].result) :
                    ret != -1) {
                        fprintf(stderr, "FAIL \"%s\": %d, \"%s\"\n",
                                paths[i].path, ret, buf);
                        failed = 1;
                }
        }
        /* These took hours when every match moved the rest of the path. */
        alarm(30);
        for (i = 0; i < sizeof(parts) / sizeof(parts[0]); i++) {
                len = strlen(parts[i]);
                for (pos = 0; pos + len < SIZE; pos += len) {
                        memcpy(buf + pos, parts[i], len);
                }
                strcpy(buf + pos, "/b");
                ret = nfs_normalize_path(nfs, buf);
                if (ret || strcmp(buf, "/b")) {
                        fprintf(stderr, "FAIL long \"%s\": %d\n", parts[i],
                                ret);
                        failed = 1;
                }
        }
        free(buf);
        nfs_destroy_context(nfs);
        return failed;
}
#endif
