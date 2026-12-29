/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The state an NFSv4.0 file handle carries from one lock call to the next. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#ifdef WIN32
int main(void) { return 77; }
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-private.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL: %s:%d: %s\n", \
        __FILE__, __LINE__, #x); exit(1); } } while (0)

static int peer, calls, last_status;
static nfsstat4 answer;         /* what the server says to the next request */
static uint32_t lock_stateid;   /* seqid of the lock stateid it gave out */

static void read_exact(void *buffer, size_t size)
{
        char *p = buffer;

        while (size) {
                ssize_t count = read(peer, p, size);

                CHECK(count > 0);
                p += count;
                size -= (size_t)count;
        }
}

static nfsstat4 run_lock(const LOCK4args *arg, LOCK4res *res)
{
        if (!arg->locker.new_lock_owner) {
                CHECK(arg->locker.locker4_u.lock_owner.lock_stateid.seqid ==
                      lock_stateid);
        }
        res->status = answer;
        if (answer == NFS4_OK) {
                res->LOCK4res_u.resok4.lock_stateid.seqid = ++lock_stateid;
        } else if (answer == NFS4ERR_DENIED) {
                res->LOCK4res_u.denied.owner.owner.owner_val = "other";
                res->LOCK4res_u.denied.owner.owner.owner_len = 5;
        }
        return answer;
}

static nfsstat4 run_unlock(const LOCKU4args *arg, LOCKU4res *res)
{
        CHECK(arg->lock_stateid.seqid == lock_stateid);
        res->LOCKU4res_u.lock_stateid.seqid = ++lock_stateid;
        return NFS4_OK;
}

static void serve(struct rpc_context *rpc)
{
        static uint32_t request[1024], reply[1024];
        struct rpc_msg call, msg;
        COMPOUND4args args;
        COMPOUND4res res;
        nfs_resop4 ops[4];
        uint32_t size, i;
        ZDR in, out;

        read_exact(&size, 4);
        size = ntohl(size) & 0x7fffffffu;
        CHECK(size <= sizeof(request));
        read_exact(request, size);

        memset(&call, 0, sizeof(call));
        memset(&msg, 0, sizeof(msg));
        memset(&args, 0, sizeof(args));
        memset(&res, 0, sizeof(res));
        memset(ops, 0, sizeof(ops));
        zdrmem_create(&in, (char *)request, size, ZDR_DECODE);
        CHECK(zdr_callmsg(rpc, &in, &call));
        CHECK(zdr_COMPOUND4args(&in, &args));
        CHECK(args.argarray.argarray_len <= 4);

        for (i = 0; i < args.argarray.argarray_len; i++) {
                nfs_argop4 *arg = &args.argarray.argarray_val[i];

                ops[i].resop = arg->argop;
                switch (arg->argop) {
                case OP_PUTFH:
                        break;
                case OP_LOCK:
                        res.status = run_lock(&arg->nfs_argop4_u.oplock,
                                              &ops[i].nfs_resop4_u.oplock);
                        break;
                case OP_LOCKU:
                        res.status = run_unlock(&arg->nfs_argop4_u.oplocku,
                                                &ops[i].nfs_resop4_u.oplocku);
                        break;
                default:
                        CHECK(!"unexpected NFSv4 operation");
                }
        }

        res.resarray.resarray_val = ops;
        res.resarray.resarray_len = args.argarray.argarray_len;
        msg.xid = call.xid;
        msg.direction = REPLY;
        msg.body.rbody.stat = MSG_ACCEPTED;
        msg.body.rbody.reply.areply.stat = SUCCESS;
        msg.body.rbody.reply.areply.reply_data.results.where = (char *)&res;
        msg.body.rbody.reply.areply.reply_data.results.proc =
                (zdrproc_t)zdr_COMPOUND4res;
        zdrmem_create(&out, (char *)&reply[1], sizeof(reply) - 4, ZDR_ENCODE);
        CHECK(zdr_replymsg(rpc, &out, &msg));
        size = zdr_getpos(&out);
        reply[0] = htonl(size | 0x80000000u);
        CHECK(write(peer, reply, size + 4) == (ssize_t)size + 4);
        zdr_destroy(&out);
        zdr_destroy(&in);
}

static void done_cb(int status, struct nfs_context *nfs, void *data,
                    void *private_data)
{
        (void)nfs;
        (void)data;
        (void)private_data;
        calls++;
        last_status = status;
}

static int finish(struct nfs_context *nfs)
{
        struct pollfd pfd[2];
        int i;

        for (i = 0; i < 100 && calls == 0; i++) {
                pfd[0].fd = nfs_get_fd(nfs);
                pfd[0].events = nfs_which_events(nfs);
                pfd[1].fd = peer;
                pfd[1].events = POLLIN;
                CHECK(poll(pfd, 2, 2000) > 0);
                CHECK(nfs_service(nfs, pfd[0].revents) == 0);
                if (pfd[1].revents & POLLIN) {
                        serve(nfs_get_rpc_context(nfs));
                }
        }
        CHECK(calls == 1);
        calls = 0;
        return last_status;
}

static int do_fcntl(struct nfs_context *nfs, struct nfsfh *fh, int type)
{
        struct nfs4_flock fl;

        memset(&fl, 0, sizeof(fl));
        fl.l_type = type;
        fl.l_whence = SEEK_SET;
        fl.l_len = 1;
        CHECK(nfs_fcntl_async(nfs, fh, NFS4_F_SETLK, &fl, done_cb, NULL) == 0);
        return finish(nfs);
}

static int do_lockf(struct nfs_context *nfs, struct nfsfh *fh,
                    enum nfs4_lock_op cmd)
{
        CHECK(nfs_lockf_async(nfs, fh, cmd, 1, done_cb, NULL) == 0);
        return finish(nfs);
}

static struct nfs_context *start(struct nfsfh *fh)
{
        struct nfs_context *nfs = nfs_init_context();
        struct rpc_context *rpc;
        int sv[2];

        CHECK(nfs != NULL);
        rpc = nfs_get_rpc_context(nfs);
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        CHECK(fcntl(sv[0], F_SETFL, O_NONBLOCK) == 0);
        peer = sv[1];
        rpc_set_fd(rpc, sv[0]);
        rpc->is_connected = 1;
        rpc->program = NFS4_PROGRAM;
        rpc->version = NFS_V4;
        nfs->nfsi->version = NFS_V4;
        memset(fh, 0, sizeof(*fh));
        fh->fh.val = "file";
        fh->fh.len = 4;
        answer = NFS4_OK;
        lock_stateid = 0;
        return nfs;
}

static void end(struct nfs_context *nfs)
{
        nfs_destroy_context(nfs);
        close(peer);
}

/* LOCK and LOCKU both return a new stateid, which the next call has to use. */
static void test_stateid(void)
{
        struct nfsfh fh;
        struct nfs_context *nfs = start(&fh);
        int i;

        for (i = 0; i < 3; i++) {
                CHECK(do_fcntl(nfs, &fh, F_WRLCK) == 0);
                CHECK(do_fcntl(nfs, &fh, F_UNLCK) == 0);
                CHECK(do_lockf(nfs, &fh, NFS4_F_TLOCK) == 0);
                CHECK(do_lockf(nfs, &fh, NFS4_F_ULOCK) == 0);
        }
        CHECK(lock_stateid == 12);
        end(nfs);
        puts("PASS: lock stateid");
}

int main(void)
{
        test_stateid();
        return 0;
}
#endif
