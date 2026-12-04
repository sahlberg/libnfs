/* SPDX-License-Identifier: GPL-3.0-or-later */
/* A path too deep for one COMPOUND, against a peer that limits COMPOUNDs. */
#define _GNU_SOURCE
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-private.h"

#define CHECK(expr, ...) do { if (!(expr)) { \
        fprintf(stderr, "FAIL: " __VA_ARGS__); fputc('\n', stderr); exit(1); \
} } while (0)
#define MAX_OPS 64

struct fixture {
        struct nfs_context *nfs;
        int peer;
        const char *name;
        /*
         * The peer takes limit operations. A longer COMPOUND gets
         * NFS4ERR_RESOURCE, with no results if empty is set and at
         * operation limit otherwise. stop puts NFS4ERR_RESOURCE at that
         * operation of a COMPOUND it would take, -1 for the last. Request
         * number mute gets no reply, request number delay NFS4ERR_DELAY at
         * its first LOOKUP.
         */
        uint32_t limit;
        int empty, stop, mute, delay;
        int requests, refused, opens, calls, errors, status;
};

static void read_exact(int fd, void *buffer, size_t size)
{
        char *p = buffer;
        while (size) {
                ssize_t count = read(fd, p, size);
                if (count < 0 && errno == EINTR) continue;
                CHECK(count > 0, "read RPC record: %s", strerror(errno));
                p += count;
                size -= (size_t)count;
        }
}

static void write_exact(int fd, const void *buffer, size_t size)
{
        const char *p = buffer;
        while (size) {
                ssize_t count = write(fd, p, size);
                if (count < 0 && errno == EINTR) continue;
                CHECK(count > 0, "write RPC record: %s", strerror(errno));
                p += count;
                size -= (size_t)count;
        }
}

static void result_op(nfs_resop4 *result, const nfs_argop4 *arg, nfsstat4 status)
{
        result->resop = arg->argop;
        switch (arg->argop) {
        case OP_SEQUENCE: {
                SEQUENCE4res *res = &result->nfs_resop4_u.opsequence;
                const SEQUENCE4args *seq = &arg->nfs_argop4_u.opsequence;
                res->sr_status = status;
                memcpy(res->SEQUENCE4res_u.sr_resok4.sr_sessionid,
                       seq->sa_sessionid, sizeof(sessionid4));
                res->SEQUENCE4res_u.sr_resok4.sr_sequenceid = seq->sa_sequenceid;
                res->SEQUENCE4res_u.sr_resok4.sr_slotid = seq->sa_slotid;
                res->SEQUENCE4res_u.sr_resok4.sr_highest_slotid = 1;
                res->SEQUENCE4res_u.sr_resok4.sr_target_highest_slotid = 1;
                break;
        }
        case OP_PUTROOTFH: result->nfs_resop4_u.opputrootfh.status = status; break;
        case OP_PUTFH: result->nfs_resop4_u.opputfh.status = status; break;
        case OP_LOOKUP: result->nfs_resop4_u.oplookup.status = status; break;
        case OP_GETATTR: result->nfs_resop4_u.opgetattr.status = status; break;
        case OP_ACCESS: result->nfs_resop4_u.opaccess.status = status; break;
        case OP_OPEN:
                result->nfs_resop4_u.opopen.status = status;
                result->nfs_resop4_u.opopen.OPEN4res_u.resok4.stateid.seqid = 1;
                result->nfs_resop4_u.opopen.OPEN4res_u.resok4.delegation.delegation_type = OPEN_DELEGATE_NONE;
                break;
        case OP_GETFH:
                result->nfs_resop4_u.opgetfh.status = status;
                result->nfs_resop4_u.opgetfh.GETFH4res_u.resok4.object.nfs_fh4_val = "dir";
                result->nfs_resop4_u.opgetfh.GETFH4res_u.resok4.object.nfs_fh4_len = 3;
                break;
        default: CHECK(0, "unsupported fixture op %u", arg->argop);
        }
}

static void serve(struct fixture *f)
{
        static char request[8192], reply[8192];
        static nfs_resop4 ops[MAX_OPS];
        uint32_t marker, size, i, count, length;
        ZDR decoder, encoder;
        struct rpc_msg call = {0}, response = {0};
        COMPOUND4args args = {0};
        COMPOUND4res result = {0};
        nfsstat4 error = NFS4_OK;

        read_exact(f->peer, &marker, sizeof(marker));
        marker = ntohl(marker);
        CHECK(marker & 0x80000000u, "fragmented request not expected");
        size = marker & 0x7fffffffu;
        CHECK(size <= sizeof(request), "oversized RPC request");
        read_exact(f->peer, request, size);
        zdrmem_create(&decoder, request, size, ZDR_DECODE);
        CHECK(zdr_callmsg(f->nfs->rpc, &decoder, &call), "decode RPC call");
        CHECK(zdr_COMPOUND4args(&decoder, &args), "decode NFS compound");
        count = args.argarray.argarray_len;
        CHECK(count <= MAX_OPS, "%s: %u operations", f->name, count);
        f->requests++;
        CHECK(f->requests <= 20, "%s: unbounded retry", f->name);

        if (f->requests == f->mute) {
                zdr_destroy(&decoder);
                return;
        }

        length = count;
        if (f->requests == f->delay) {
                error = NFS4ERR_DELAY;
                length = 3;
        } else if (count > f->limit) {
                f->refused++;
                error = NFS4ERR_RESOURCE;
                length = f->empty ? 0 : f->limit;
        } else if (f->stop) {
                error = NFS4ERR_RESOURCE;
                length = f->stop < 0 ? count : (uint32_t)f->stop;
        }
        memset(ops, 0, sizeof(ops));
        result.status = error;
        result.resarray.resarray_val = ops;
        result.resarray.resarray_len = length;
        for (i = 0; i < length; i++) {
                nfsstat4 status = i + 1 == length ? error : NFS4_OK;
                result_op(&ops[i], &args.argarray.argarray_val[i], status);
                if (ops[i].resop == OP_OPEN && status == NFS4_OK) f->opens++;
        }
        response.xid = call.xid;
        response.direction = REPLY;
        response.body.rbody.stat = MSG_ACCEPTED;
        response.body.rbody.reply.areply.stat = SUCCESS;
        response.body.rbody.reply.areply.reply_data.results.where = (char *)&result;
        response.body.rbody.reply.areply.reply_data.results.proc = (zdrproc_t)zdr_COMPOUND4res;
        zdrmem_create(&encoder, reply, sizeof(reply), ZDR_ENCODE);
        CHECK(zdr_replymsg(f->nfs->rpc, &encoder, &response), "encode RPC reply");
        size = zdr_getpos(&encoder);
        marker = htonl(size | 0x80000000u);
        write_exact(f->peer, &marker, sizeof(marker));
        write_exact(f->peer, reply, size);
        zdr_destroy(&encoder);
        zdr_destroy(&decoder);
}

static void done(int status, struct nfs_context *nfs, void *data, void *private_data)
{
        struct fixture *f = private_data;
        (void)nfs;
        (void)data;
        f->calls++;
        f->errors += status != 0;
        f->status = status;
}

static int finish(struct fixture *f, int pending)
{
        uint64_t start = rpc_current_time();
        int calls = f->calls;

        while (f->calls < calls + pending) {
                struct pollfd fd[2] = {
                        {.fd = nfs_get_fd(f->nfs), .events = nfs_which_events(f->nfs)},
                        {.fd = f->peer, .events = POLLIN}
                };
                CHECK(rpc_current_time() - start < 15000, "%s: deadline exceeded", f->name);
                CHECK(poll(fd, 2, 10) >= 0, "poll");
                CHECK(nfs_service(f->nfs, fd[0].revents) == 0, "nfs_service: %s",
                      nfs_get_error(f->nfs));
                if (fd[1].revents & POLLIN) serve(f);
        }
        CHECK(f->calls == calls + pending, "%s: callback called twice", f->name);
        return f->status;
}

static const char *deep(int depth, const char *leaf)
{
        static char path[2 * MAX_OPS + 8];
        char *p = path;

        while (depth--) {
                *p++ = '/';
                *p++ = 'd';
        }
        strcpy(p, leaf);
        return path;
}

static int stat_deep(struct fixture *f, int depth)
{
        CHECK(nfs_stat64_async(f->nfs, deep(depth, ""), done, f) == 0,
              "%s: queue stat: %s", f->name, nfs_get_error(f->nfs));
        return finish(f, 1);
}

static int open_deep(struct fixture *f, int depth)
{
        CHECK(nfs_open_async(f->nfs, deep(depth, "/f"), O_RDONLY, done, f) == 0,
              "%s: queue open: %s", f->name, nfs_get_error(f->nfs));
        return finish(f, 1);
}

static void start(struct fixture *f, const char *name, uint32_t minorversion,
                  uint32_t limit, int empty, int stop)
{
        struct timeval timeout = {.tv_sec = 2};
        struct rpc_context *rpc;
        int pair[2];

        memset(f, 0, sizeof(*f));
        f->name = name;
        f->limit = limit;
        f->empty = empty;
        f->stop = stop;
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "socketpair");
        CHECK(fcntl(pair[0], F_SETFL, O_NONBLOCK) == 0, "nonblocking client");
        CHECK(setsockopt(pair[1], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0,
              "peer timeout");
        f->peer = pair[1];
        f->nfs = nfs_init_context();
        CHECK(f->nfs, "create NFS context");
        rpc = f->nfs->rpc;
        rpc_set_fd(rpc, pair[0]);
        rpc->is_connected = 1;
        rpc->program = NFS4_PROGRAM;
        rpc->version = NFS_V4;
        f->nfs->nfsi->version = NFS_V4;
#ifdef HAVE_NFS4_2
        rpc->nfs4_minorversion = minorversion;
        if (minorversion) {
                sessionid4 session = {1};

                f->nfs->nfsi->version = NFS_V4_2;
                CHECK(nfs4_session_init(rpc, session, 2) == 0, "create session");
                rpc->nfs4_max_ops = limit;
        }
#else
        (void)minorversion;
#endif
}

static void end(struct fixture *f)
{
        CHECK(rpc_queue_length(f->nfs->rpc) == 0, "%s: request leak", f->name);
        nfs_destroy_context(f->nfs);
        close(f->peer);
        printf("PASS: %s\n", f->name);
}

int main(void)
{
        struct fixture f;

        start(&f, "NFSv4.0, no results for a COMPOUND that is too long", 0, 16, 1, 0);
        CHECK(stat_deep(&f, 40) == 0 && f.requests == 5 && f.refused == 1,
              "%s: status %d, %d requests, %d refused", f.name, f.status,
              f.requests, f.refused);
        CHECK(stat_deep(&f, 40) == 0 && f.requests == 9 && f.refused == 1,
              "%s: limit not remembered, status %d, %d requests, %d refused",
              f.name, f.status, f.requests, f.refused);
        CHECK(stat_deep(&f, 5) == 0 && f.requests == 10,
              "%s: short path, status %d, %d requests", f.name, f.status,
              f.requests);
        end(&f);

        start(&f, "NFSv4.0, stopped at operation 16", 0, 16, 0, 0);
        CHECK(stat_deep(&f, 40) == 0 && f.requests == 5 && f.refused == 1 &&
              f.nfs->rpc->nfs40_refused_ops == 16,
              "%s: status %d, %d requests, %d refused, %u noted", f.name,
              f.status, f.requests, f.refused, f.nfs->rpc->nfs40_refused_ops);
        end(&f);

        start(&f, "NFSv4.0, NFS4ERR_RESOURCE that is not about length", 0, MAX_OPS, 0, 3);
        CHECK(stat_deep(&f, 40) == -EIO && f.requests == 1 &&
              f.nfs->rpc->nfs40_refused_ops == 0,
              "%s: status %d, %d requests, %u noted", f.name, f.status,
              f.requests, f.nfs->rpc->nfs40_refused_ops);
        end(&f);

        start(&f, "NFSv4.0, NFS4ERR_RESOURCE after the OPEN ran", 0, MAX_OPS, 0, -1);
        CHECK(open_deep(&f, 40) == -EIO && f.requests == 1 && f.opens == 1,
              "%s: status %d, %d requests, %d opens", f.name, f.status,
              f.requests, f.opens);
        end(&f);

        start(&f, "NFSv4.0, two walks at once", 0, 16, 1, 0);
        CHECK(nfs_stat64_async(f.nfs, deep(40, ""), done, &f) == 0 &&
              nfs_stat64_async(f.nfs, deep(40, ""), done, &f) == 0,
              "%s: queue stat: %s", f.name, nfs_get_error(f.nfs));
        finish(&f, 2);
        CHECK(f.errors == 0 && f.requests == 10 && f.refused == 2,
              "%s: %d errors, %d requests, %d refused", f.name, f.errors,
              f.requests, f.refused);
        end(&f);

        start(&f, "NFSv4.0, no reply in the middle of the walk", 0, 16, 1, 0);
        nfs_set_timeout(f.nfs, 200);
        f.mute = 3;
        CHECK(stat_deep(&f, 40) == -EINTR && f.requests == 3,
              "%s: status %d, %d requests", f.name, f.status, f.requests);
        CHECK(stat_deep(&f, 5) == 0 && f.requests == 4,
              "%s: next call, status %d, %d requests", f.name, f.status,
              f.requests);
        end(&f);

#ifdef HAVE_NFS4_2
        start(&f, "NFSv4.1, session that grants 8 operations", 1, 8, 0, 0);
        CHECK(stat_deep(&f, 40) == 0 && f.requests == 9 && f.refused == 0,
              "%s: status %d, %d requests, %d refused", f.name, f.status,
              f.requests, f.refused);
        end(&f);

        start(&f, "NFSv4.1, NFS4ERR_DELAY in the middle of the walk", 1, 8, 0, 0);
        f.delay = 3;
        CHECK(stat_deep(&f, 40) == 0 && f.requests == 10,
              "%s: status %d, %d requests", f.name, f.status, f.requests);
        end(&f);
#endif
        puts("PASS: deep paths");
        return 0;
}
