/* A server must not return a directory entry whose name has a '/' in it. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#ifdef WIN32
int main(void) { return 77; }
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-private.h"

#define CHECK(x) do { if (!(x)) { \
        fprintf(stderr, "FAIL %d: %s, name \"%s\": %s\n", __LINE__, \
                modes[mode], names[1], #x); exit(1); \
} } while (0)

enum { PLUS, PLAIN, V4 };
static const char *modes[] = { "READDIRPLUS", "READDIR", "NFSv4 READDIR" };
static int mode, peer, calls, last_status, seen;
/* The directory. Only names[1] changes. */
static char *names[3] = { "first", NULL, "last" };

static void read_exact(char *buf, size_t size)
{
        while (size) {
                ssize_t count = read(peer, buf, size);

                CHECK(count > 0);
                buf += count;
                size -= count;
        }
}

static void send_reply(struct rpc_context *rpc, uint32_t xid, void *res,
                       zdrproc_t proc)
{
        static char buf[8192];
        struct rpc_msg msg;
        uint32_t size;
        ZDR zdr;

        memset(&msg, 0, sizeof(msg));
        msg.xid = xid;
        msg.direction = REPLY;
        msg.body.rbody.stat = MSG_ACCEPTED;
        msg.body.rbody.reply.areply.stat = SUCCESS;
        msg.body.rbody.reply.areply.reply_data.results.where = res;
        msg.body.rbody.reply.areply.reply_data.results.proc = proc;
        zdrmem_create(&zdr, buf + 4, sizeof(buf) - 4, ZDR_ENCODE);
        CHECK(zdr_replymsg(rpc, &zdr, &msg));
        size = zdr_getpos(&zdr);
        zdr_destroy(&zdr);
        *(uint32_t *)(void *)buf = htonl(size | 0x80000000u);
        CHECK(write(peer, buf, size + 4) == (ssize_t)size + 4);
}

static void serve_v3(struct rpc_context *rpc, struct rpc_msg *call)
{
        int i;

        switch (call->body.cbody.proc) {
        case NFS3_GETATTR: {
                GETATTR3res res;

                memset(&res, 0, sizeof(res));
                res.GETATTR3res_u.resok.obj_attributes.type = NF3DIR;
                send_reply(rpc, call->xid, &res, (zdrproc_t)zdr_GETATTR3res);
                break;
        }
        case NFS3_LOOKUP: {
                LOOKUP3res res;

                memset(&res, 0, sizeof(res));
                res.status = NFS3ERR_ACCES;
                send_reply(rpc, call->xid, &res, (zdrproc_t)zdr_LOOKUP3res);
                break;
        }
        case NFS3_READDIRPLUS: {
                READDIRPLUS3res res;
                entryplus3 e[3];

                memset(&res, 0, sizeof(res));
                memset(e, 0, sizeof(e));
                for (i = 0; i < 3; i++) {
                        e[i].name = names[i];
                        e[i].cookie = i + 1;
                        e[i].nextentry = i < 2 ? &e[i + 1] : NULL;
                }
                res.READDIRPLUS3res_u.resok.reply.entries = e;
                res.READDIRPLUS3res_u.resok.reply.eof = 1;
                if (mode == PLAIN) {
                        res.status = NFS3ERR_NOTSUPP;
                }
                send_reply(rpc, call->xid, &res,
                           (zdrproc_t)zdr_READDIRPLUS3res);
                break;
        }
        case NFS3_READDIR: {
                READDIR3res res;
                entry3 e[3];

                memset(&res, 0, sizeof(res));
                memset(e, 0, sizeof(e));
                for (i = 0; i < 3; i++) {
                        e[i].name = names[i];
                        e[i].cookie = i + 1;
                        e[i].nextentry = i < 2 ? &e[i + 1] : NULL;
                }
                res.READDIR3res_u.resok.reply.entries = e;
                res.READDIR3res_u.resok.reply.eof = 1;
                send_reply(rpc, call->xid, &res, (zdrproc_t)zdr_READDIR3res);
                break;
        }
        default:
                CHECK(!"unexpected NFSv3 call");
        }
}

static void serve_v4(struct rpc_context *rpc, struct rpc_msg *call, ZDR *zdr)
{
        COMPOUND4args args;
        COMPOUND4res res;
        nfs_resop4 ops[16];
        GETFH4resok *fh;
        READDIR4resok *dir;
        entry4 e[3];
        uint32_t i;

        memset(&args, 0, sizeof(args));
        memset(&res, 0, sizeof(res));
        memset(ops, 0, sizeof(ops));
        memset(e, 0, sizeof(e));
        CHECK(zdr_COMPOUND4args(zdr, &args));
        CHECK(args.argarray.argarray_len <= 16);
        for (i = 0; i < 3; i++) {
                e[i].name.utf8string_val = names[i];
                e[i].name.utf8string_len = strlen(names[i]);
                e[i].cookie = i + 3;
                e[i].nextentry = i < 2 ? &e[i + 1] : NULL;
        }
        for (i = 0; i < args.argarray.argarray_len; i++) {
                ops[i].resop = args.argarray.argarray_val[i].argop;
                switch (ops[i].resop) {
                case OP_PUTROOTFH:
                case OP_PUTFH:
                case OP_GETATTR:
                        break;
                case OP_GETFH:
                        fh = &ops[i].nfs_resop4_u.opgetfh.GETFH4res_u.resok4;
                        fh->object.nfs_fh4_val = "dir";
                        fh->object.nfs_fh4_len = 3;
                        break;
                case OP_READDIR:
                        dir = &ops[i].nfs_resop4_u.opreaddir.READDIR4res_u.resok4;
                        dir->reply.entries = e;
                        dir->reply.eof = 1;
                        break;
                default:
                        CHECK(!"unexpected NFSv4 operation");
                }
        }
        res.resarray.resarray_val = ops;
        res.resarray.resarray_len = args.argarray.argarray_len;
        send_reply(rpc, call->xid, &res, (zdrproc_t)zdr_COMPOUND4res);
}

static void serve(struct rpc_context *rpc)
{
        static char buf[8192];
        struct rpc_msg call;
        uint32_t size;
        ZDR zdr;

        read_exact((char *)&size, 4);
        size = ntohl(size) & 0x7fffffff;
        CHECK(size <= sizeof(buf));
        read_exact(buf, size);
        memset(&call, 0, sizeof(call));
        zdrmem_create(&zdr, buf, size, ZDR_DECODE);
        CHECK(zdr_callmsg(rpc, &zdr, &call));
        if (mode == V4) {
                serve_v4(rpc, &call, &zdr);
        } else {
                serve_v3(rpc, &call);
        }
        zdr_destroy(&zdr);
}

static void opendir_cb(int status, struct nfs_context *nfs, void *data,
                       void *private_data)
{
        struct nfsdirent *ent;
        int i;

        (void)private_data;
        calls++;
        last_status = status;
        if (status) {
                return;
        }
        while ((ent = nfs_readdir(nfs, data))) {
                for (i = 0; i < 3; i++) {
                        seen += !strcmp(ent->name, names[i]);
                }
        }
        nfs_closedir(nfs, data);
}

static void list(struct nfs_context *nfs, char *name, int status)
{
        struct pollfd pfd[2];
        int i;

        names[1] = name;
        calls = seen = 0;
        CHECK(nfs_opendir_async(nfs, "/", opendir_cb, NULL) == 0);
        for (i = 0; i < 100 && calls == 0; i++) {
                pfd[0].fd = nfs_get_fd(nfs);
                pfd[0].events = nfs_which_events(nfs);
                pfd[1].fd = peer;
                pfd[1].events = POLLIN;
                CHECK(poll(pfd, 2, 1000) > 0);
                CHECK(nfs_service(nfs, pfd[0].revents) == 0);
                if (pfd[1].revents & POLLIN) {
                        serve(nfs->rpc);
                }
        }
        CHECK(calls == 1);
        CHECK(last_status == status);
        CHECK(seen == (status ? 0 : 3));
        CHECK(rpc_queue_length(nfs->rpc) == 0);
}

int main(void)
{
        for (mode = PLUS; mode <= V4; mode++) {
                struct nfs_context *nfs = nfs_init_context();
                int sv[2];

                names[1] = "";
                CHECK(nfs != NULL);
                CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
                CHECK(fcntl(sv[0], F_SETFL, O_NONBLOCK) == 0);
                peer = sv[1];
                rpc_set_fd(nfs->rpc, sv[0]);
                nfs->rpc->is_connected = 1;
                nfs->rpc->program = NFS_PROGRAM;
                nfs->rpc->version = mode == V4 ? NFS_V4 : NFS_V3;
                nfs->nfsi->version = nfs->rpc->version;
                nfs->nfsi->rootfh.val = calloc(1, 1);
                CHECK(nfs->nfsi->rootfh.val != NULL);
                nfs->nfsi->rootfh.len = 1;
                nfs_set_dircache(nfs, 0);

                list(nfs, "..", 0);
                list(nfs, "a\\b", 0);
                list(nfs, "../../x", -EIO);
                list(nfs, "/x", -EIO);
                list(nfs, "x/", -EIO);
                /* The context still works after a refused reply. */
                list(nfs, "x", 0);

                nfs_destroy_context(nfs);
                close(peer);
        }
        return 0;
}
#endif
