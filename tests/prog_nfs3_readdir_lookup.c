/* The LOOKUPs sent for directory entries that came without attributes. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#ifndef __linux__
int main(void) { return 77; }
#else
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *live[64];
static int fail_after;

/* Remember what nfs_v3.c allocates with malloc(), and fail on request. */
static void *counted_malloc(size_t size)
{
        void *p;
        int i;

        if (fail_after && --fail_after == 0) {
                return NULL;
        }
        p = malloc(size);
        for (i = 0; live[i]; i++)
                ;
        live[i] = p;
        return p;
}

static void counted_free(void *p)
{
        int i;

        for (i = 0; p && i < 64; i++) {
                if (live[i] == p) {
                        live[i] = NULL;
                }
        }
        free(p);
}

#define malloc counted_malloc
#define free counted_free
#include "../lib/nfs_v3.c"
#undef malloc
#undef free

#define CHECK(x) do { if (!(x)) { \
        fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); exit(1); \
} } while (0)

static int calls, last_status, entries;

static void opendir_cb(int status, struct nfs_context *nfs, void *data,
                       void *private_data)
{
        struct nfsdir *nfsdir = data;
        struct nfsdirent *ent;

        (void)private_data;
        calls++;
        last_status = status;
        entries = 0;
        if (status == 0) {
                for (ent = nfsdir->entries; ent; ent = ent->next) {
                        CHECK(ent->type == 0);
                        entries++;
                }
                nfs_free_nfsdir(nfsdir);
        } else {
                CHECK(nfs_get_error(nfs)[0] != 0);
        }
}

static void ignore_cb(struct rpc_context *rpc, int status, void *data,
                      void *private_data)
{
        (void)rpc; (void)status; (void)data; (void)private_data;
}

/*
 * Answer a READDIR, or a READDIRPLUS without attributes, with these names.
 * fail is which malloc() fails, 0 for none. sent is how many LOOKUPs must be
 * queued. Complete them and check the result.
 */
static void run(int plus, char *name1, char *name2, int fail, int sent)
{
        struct nfs_context *nfs = nfs_init_context();
        struct nfs_cb_data *data = calloc(1, sizeof(*data));
        struct rpc_pdu *pdu[2] = { NULL, NULL };
        LOOKUP3res lookup;
        int i;

        CHECK(nfs != NULL && data != NULL);
        rpc_disable_socket(nfs->rpc, 1); /* Keep the LOOKUPs queued. */
        data->nfs = nfs;
        data->cb = opendir_cb;
        data->saved_path = strdup("/");
        data->continue_data = calloc(1, sizeof(struct nfsdir));
        CHECK(data->saved_path != NULL && data->continue_data != NULL);

        calls = 0;
        fail_after = fail;
        if (plus) {
                struct entryplus3 e[2];
                READDIRPLUS3res res;

                memset(e, 0, sizeof(e));
                memset(&res, 0, sizeof(res));
                e[0].name = name1;
                e[1].name = name2;
                e[0].nextentry = name2 ? &e[1] : NULL;
                res.READDIRPLUS3res_u.resok.reply.entries = e;
                res.READDIRPLUS3res_u.resok.reply.eof = 1;
                nfs3_opendir_cb(nfs->rpc, RPC_STATUS_SUCCESS, &res, data);
        } else {
                struct entry3 e[2];
                READDIR3res res;

                memset(e, 0, sizeof(e));
                memset(&res, 0, sizeof(res));
                e[0].name = name1;
                e[1].name = name2;
                e[0].nextentry = name2 ? &e[1] : NULL;
                res.READDIR3res_u.resok.reply.entries = e;
                res.READDIR3res_u.resok.reply.eof = 1;
                nfs3_opendir_2_cb(nfs->rpc, RPC_STATUS_SUCCESS, &res, data);
        }
        fail_after = 0;

        CHECK(rpc_queue_length(nfs->rpc) == sent);
        CHECK(calls == (sent == 0));
        memset(&lookup, 0, sizeof(lookup));
        lookup.status = NFS3ERR_ACCES;
        pdu[0] = nfs->rpc->outqueue.head;
        if (pdu[0]) {
                pdu[1] = pdu[0]->next;
        }
        for (i = 0; i < sent; i++) {
                CHECK(calls == 0);
                pdu[i]->cb(nfs->rpc, RPC_STATUS_SUCCESS, &lookup,
                           pdu[i]->private_data);
                pdu[i]->cb = ignore_cb;
        }
        CHECK(calls == 1);
        if (fail) {
                CHECK(last_status == -ENOMEM);
        } else {
                CHECK(last_status == 0);
                CHECK(entries == 1 + (name2 != NULL));
        }
        nfs_destroy_context(nfs);
        for (i = 0; i < 64; i++) {
                CHECK(live[i] == NULL);
        }
}

int main(void)
{
        /* A name the server may return but that does not fit in a request. */
        static char big[ZDR_ENCODEBUF_MINSIZE + 1];
        char a[] = "a", b[] = "b";
        int plus;

        memset(big, 'x', sizeof(big) - 1);
        for (plus = 0; plus < 2; plus++) {
                run(plus, a, b, 0, 2);
                /* The LOOKUP can not be sent: the entry has no attributes. */
                run(plus, big, NULL, 0, 0);
                run(plus, big, big, 0, 0);
                run(plus, big, a, 0, 1);
                run(plus, a, big, 0, 1);
                /* Out of memory for the first LOOKUP, then for the second. */
                run(plus, a, b, 1, 0);
                run(plus, a, b, 2, 0);
                run(plus, a, b, 3, 1);
        }
        return 0;
}
#endif
