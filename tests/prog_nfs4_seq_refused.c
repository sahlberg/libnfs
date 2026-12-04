/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * A COMPOUND that the server refuses at SEQUENCE must leave its session slot
 * usable. Runs against an in-process peer, so it needs no server.
 */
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
#include <unistd.h>
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-private.h"

#define CHECK(expr, ...) do { if (!(expr)) { \
        fprintf(stderr, "FAIL: " __VA_ARGS__); fputc('\n', stderr); exit(1); \
} } while (0)

#ifndef HAVE_NFS4_2
int main(void) { puts("SKIP: libnfs was built without NFSv4.2"); return 0; }
#else

struct scenario {
        const char *name;
        nfsstat4 error;  /* what SEQUENCE answers the first request with */
        int taken;       /* the server holds that sequence id all the same */
        int resend;      /* the first copy is lost, the error answers the second */
        int zero_copy;   /* the first request is a zero-copy READ */
};

struct fixture {
        struct rpc_context *rpc;
        int peer;
        uint32_t seqid;  /* of the one slot, as the server has it */
        int requests, status;
};

static void complete(struct rpc_context *rpc, int status, void *data, void *opaque)
{
        struct fixture *f = opaque;

        (void)rpc;
        CHECK(status == RPC_STATUS_SUCCESS, "RPC status %d", status);
        f->status = (int)((COMPOUND4res *)data)->status;
}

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

static void serve(struct fixture *f, const struct scenario *sc)
{
        char request[1024], reply[1024];
        uint32_t marker, size;
        ZDR decoder, encoder;
        struct rpc_msg call = {0}, response = {0};
        COMPOUND4args args = {0};
        COMPOUND4res result = {0};
        nfs_resop4 ops[2] = {0};
        const SEQUENCE4args *seq;
        SEQUENCE4resok *ok = &ops[0].nfs_resop4_u.opsequence.SEQUENCE4res_u.sr_resok4;
        nfsstat4 status;

        read_exact(f->peer, &marker, sizeof(marker));
        marker = ntohl(marker);
        CHECK(marker & 0x80000000u, "fragmented request not expected");
        size = marker & 0x7fffffffu;
        CHECK(size <= sizeof(request), "oversized RPC request");
        read_exact(f->peer, request, size);
        zdrmem_create(&decoder, request, size, ZDR_DECODE);
        CHECK(zdr_callmsg(f->rpc, &decoder, &call), "decode RPC call");
        CHECK(zdr_COMPOUND4args(&decoder, &args), "decode NFS compound");
        CHECK(args.argarray.argarray_len >= 2 &&
              args.argarray.argarray_val[0].argop == OP_SEQUENCE, "no SEQUENCE");
        seq = &args.argarray.argarray_val[0].nfs_argop4_u.opsequence;

        if (++f->requests <= 1 + sc->resend) {
                if (sc->taken) f->seqid = seq->sa_sequenceid;
                status = sc->error;
        } else if (seq->sa_sequenceid == f->seqid + 1) {
                f->seqid++;
                status = NFS4_OK;
        } else {
                status = NFS4ERR_SEQ_MISORDERED;
        }

        if (f->requests > sc->resend) {
                ops[0].resop = OP_SEQUENCE;
                ops[0].nfs_resop4_u.opsequence.sr_status = status;
                memcpy(ok->sr_sessionid, seq->sa_sessionid, sizeof(sessionid4));
                ok->sr_sequenceid = seq->sa_sequenceid;
                ok->sr_slotid = seq->sa_slotid;
                ops[1].resop = OP_PUTROOTFH;
                result.status = status;
                result.resarray.resarray_val = ops;
                result.resarray.resarray_len = status == NFS4_OK ? 2 : 1;
                response.xid = call.xid;
                response.direction = REPLY;
                response.body.rbody.stat = MSG_ACCEPTED;
                response.body.rbody.reply.areply.stat = SUCCESS;
                response.body.rbody.reply.areply.reply_data.results.where = (char *)&result;
                response.body.rbody.reply.areply.reply_data.results.proc = (zdrproc_t)zdr_COMPOUND4res;
                zdrmem_create(&encoder, reply, sizeof(reply), ZDR_ENCODE);
                CHECK(zdr_replymsg(f->rpc, &encoder, &response), "encode RPC reply");
                size = zdr_getpos(&encoder);
                marker = htonl(size | 0x80000000u);
                write_exact(f->peer, &marker, sizeof(marker));
                write_exact(f->peer, reply, size);
                zdr_destroy(&encoder);
        }
        zdr_destroy(&decoder);
}

/* Send SEQUENCE, PUTROOTFH and maybe READ, then wait for the answer. */
static int request(struct fixture *f, const struct scenario *sc, int zero_copy)
{
        static char buf[64];
        nfs_argop4 ops[3] = {0};
        COMPOUND4args args = {0};
        uint64_t start = rpc_current_time();

        ops[0].argop = OP_SEQUENCE;
        ops[1].argop = OP_PUTROOTFH;
        ops[2].argop = OP_READ;
        ops[2].nfs_argop4_u.opread.count = sizeof(buf);
        args.argarray.argarray_val = ops;
        args.argarray.argarray_len = 2 + zero_copy;
        f->status = -1;
        CHECK(zero_copy ? rpc_nfs4_read_task(f->rpc, complete, buf, sizeof(buf), &args, f)
                   : rpc_nfs4_compound_task(f->rpc, complete, &args, f),
              "queue compound: %s", rpc_get_error(f->rpc));

        while (f->status < 0) {
                struct pollfd fd[2] = {
                        {.fd = rpc_get_fd(f->rpc), .events = rpc_which_events(f->rpc)},
                        {.fd = f->peer, .events = POLLIN}
                };
                CHECK(rpc_current_time() - start < 5000, "%s: no answer", sc->name);
                CHECK(poll(fd, 2, 10) >= 0, "poll");
                CHECK(rpc_service(f->rpc, fd[0].revents) == 0, "rpc_service: %s",
                      rpc_get_error(f->rpc));
                if (fd[1].revents & POLLIN) serve(f, sc);
        }
        return f->status;
}

static void run(const struct scenario *sc)
{
        struct fixture f = {0};
        sessionid4 session = {1};
        struct timeval timeout = {.tv_sec = 2};
        int pair[2], status;

        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "socketpair");
        CHECK(fcntl(pair[0], F_SETFL, O_NONBLOCK) == 0, "nonblocking client");
        CHECK(setsockopt(pair[1], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0,
              "peer timeout");
        f.peer = pair[1];
        f.rpc = rpc_init_context();
        CHECK(f.rpc, "create RPC context");
        rpc_set_fd(f.rpc, pair[0]);
        f.rpc->is_connected = 1;
        f.rpc->program = NFS4_PROGRAM;
        f.rpc->version = NFS_V4;
        f.rpc->nfs4_minorversion = 1;
        /* One slot, so the second request has to use the one the first had. */
        CHECK(nfs4_session_init(f.rpc, session, 1) == 0, "create session");
        if (sc->resend) {
                /* Timeouts are scanned once a second: resend then, no reconnect. */
                f.rpc->timeout = 500;
                f.rpc->retrans = 100;
        }

        status = request(&f, sc, sc->zero_copy);
        CHECK(status == (int)sc->error && f.requests == 1 + sc->resend,
              "%s: first request got %s after %d copies", sc->name,
              nfsstat4_to_str(status), f.requests);
        status = request(&f, sc, 0);
        CHECK(status == NFS4_OK, "%s: the slot is out of step, its next request got %s",
              sc->name, nfsstat4_to_str(status));

        rpc_destroy_context(f.rpc);
        close(f.peer);
        printf("PASS: %s\n", sc->name);
}

int main(void)
{
        static const struct scenario scenarios[] = {
                {"refused", NFS4ERR_TOO_MANY_OPS, 0, 0, 0},
                {"refused zero-copy READ", NFS4ERR_TOO_MANY_OPS, 0, 0, 1},
                {"false retry", NFS4ERR_SEQ_FALSE_RETRY, 1, 0, 0},
                {"retry in progress", NFS4ERR_DELAY, 1, 1, 0},
        };
        size_t i;

        for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
                run(&scenarios[i]);
        }
        return 0;
}
#endif
