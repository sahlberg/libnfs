/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * nfs_fcntl_async() with SEEK_END asks for the file size and then sends the
 * LOCK. If the LOCK can not be queued the callback has to run exactly once,
 * and the callback data must not be used or freed after that.
 */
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

#define FILE_SIZE 4096

static int peer, calls, last_status, locks;
static char long_fh[NFS4_FHSIZE + 1];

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

static void serve(struct rpc_context *rpc)
{
        static uint32_t request[1024], reply[1024];
        uint32_t file_size[2] = { 0, htonl(FILE_SIZE) };
        uint32_t bitmap = 1u << FATTR4_SIZE;
        struct rpc_msg call, msg;
        COMPOUND4args args;
        COMPOUND4res res;
        nfs_resop4 ops[4];
        fattr4 *attr;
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
                case OP_GETATTR:
                        attr = &ops[i].nfs_resop4_u.opgetattr.GETATTR4res_u.resok4.obj_attributes;
                        attr->attrmask.bitmap4_len = 1;
                        attr->attrmask.bitmap4_val = &bitmap;
                        attr->attr_vals.attrlist4_len = sizeof(file_size);
                        attr->attr_vals.attrlist4_val = (char *)file_size;
                        break;
                case OP_LOCK:
                        locks++;
                        CHECK(arg->nfs_argop4_u.oplock.offset == FILE_SIZE + 10);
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

static void lock_cb(int status, struct nfs_context *nfs, void *data,
                    void *private_data)
{
        (void)nfs;
        (void)data;
        CHECK(private_data == &calls);
        calls++;
        last_status = status;
}

static int lock(struct nfs_context *nfs, struct nfsfh *fh, int whence,
                int fail)
{
        struct nfs4_flock fl;
        struct pollfd pfd[2];
        int i;

        memset(&fl, 0, sizeof(fl));
        fl.l_type = F_WRLCK;
        fl.l_whence = whence;
        fl.l_start = 10;
        fl.l_len = 1;

        calls = locks = 0;
        if (nfs_fcntl_async(nfs, fh, NFS4_F_SETLK, &fl, lock_cb, &calls)) {
                return -1;
        }
        if (fail) {
                /* The GETATTR is queued. The LOCK won't encode with this. */
                fh->fh.val = long_fh;
                fh->fh.len = sizeof(long_fh);
        }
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
        CHECK(rpc_queue_length(nfs_get_rpc_context(nfs)) == 0);
        return 0;
}

int main(void)
{
        struct nfs_context *nfs = nfs_init_context();
        struct rpc_context *rpc;
        struct nfsfh fh;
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
        memset(&fh, 0, sizeof(fh));
        fh.fh.val = "file";
        fh.fh.len = 4;

        CHECK(lock(nfs, &fh, SEEK_END, 1) == 0);
        CHECK(last_status == -ENOMEM);
        CHECK(locks == 0);

        /* Without the size to ask for first, the call itself fails. */
        CHECK(lock(nfs, &fh, SEEK_SET, 0) == -1);
        CHECK(lock(nfs, &fh, SEEK_CUR, 0) == -1);
        CHECK(calls == 0);

        /* The context and the file handle are still usable. */
        fh.fh.val = "file";
        fh.fh.len = 4;
        CHECK(lock(nfs, &fh, SEEK_END, 0) == 0);
        CHECK(last_status == 0);
        CHECK(locks == 1);

        nfs_destroy_context(nfs);
        close(peer);
        puts("PASS: NFSv4 lock that can not be queued");
        return 0;
}
#endif
