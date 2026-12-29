/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Mounting again on a context must free the root filehandle it still has. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#ifndef __linux__
int main(void) { return 77; }
#else
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *old_root;

static void watched_free(void *p)
{
        if (p == old_root) {
                old_root = NULL;
        }
        free(p);
}

#define free watched_free
#include "../lib/nfs_v4.c"
#include "../lib/nfs_v3.c"
#undef free

#define CHECK(x) do { if (!(x)) { \
        fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); exit(1); \
} } while (0)

static void mount_cb(int status, struct nfs_context *nfs, void *data,
                     void *private_data)
{
        (void)status; (void)nfs; (void)data; (void)private_data;
}

static struct nfs_context *init_context(void)
{
        struct nfs_context *nfs = nfs_init_context();

        CHECK(nfs != NULL);
        rpc_disable_socket(nfs->rpc, 1); /* Keep the next call queued. */
        return nfs;
}

/* The server answers MNT with this filehandle. */
static void mount_v3(struct nfs_context *nfs, char *handle)
{
        struct nfs_cb_data *data = calloc(1, sizeof(*data));
        mountres3 res;

        CHECK(data != NULL);
        data->nfs = nfs;
        data->cb = mount_cb;
        memset(&res, 0, sizeof(res));
        res.mountres3_u.mountinfo.fhandle.fhandle3_len = strlen(handle);
        res.mountres3_u.mountinfo.fhandle.fhandle3_val = handle;
        nfs3_mount_2_cb(nfs->rpc, RPC_STATUS_SUCCESS, &res, data);
        CHECK(nfs->nfsi->rootfh.len == (int)strlen(handle));
        CHECK(memcmp(nfs->nfsi->rootfh.val, handle, strlen(handle)) == 0);
}

static void test_v3(void)
{
        struct nfs_context *nfs = init_context();

        mount_v3(nfs, "first");
        old_root = nfs->nfsi->rootfh.val;
        mount_v3(nfs, "second one");
        CHECK(old_root == NULL);
        nfs_destroy_context(nfs);
}

static void test_v4(void)
{
        struct nfs_context *nfs = init_context();
        struct nfs4_cb_data *data = calloc(1, sizeof(*data));

        CHECK(data != NULL);
        data->nfs = nfs;
        data->cb = mount_cb;
        data->path = strdup("/export");
        old_root = nfs->nfsi->rootfh.val = strdup("first");
        CHECK(data->path != NULL && old_root != NULL);
        nfs->nfsi->rootfh.len = 5;

        nfs4_mount_start_getfh(nfs, data, NULL);
        CHECK(old_root == NULL);
        /* No root, so the lookup of the export starts with PUTROOTFH. */
        CHECK(nfs->nfsi->rootfh.len == 0);
        CHECK(rpc_queue_length(nfs->rpc) == 1);
        nfs_destroy_context(nfs);
}

int main(void)
{
        test_v3();
        test_v4();
        return 0;
}
#endif
