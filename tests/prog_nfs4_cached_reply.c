/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The server has to be asked to keep the reply to a COMPOUND that can not be
 * sent again, so that the call succeeds when that reply is lost. Runs against
 * an in-process peer, so it needs no server.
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
        nfs_opnum4 ops[2];   /* after SEQUENCE and PUTROOTFH */
        int lookups;         /* before those */
        uint32_t max_cached; /* what the server granted */
        int kept;            /* the reply has to be kept */
        int lost;            /* the first reply gets lost */
        int more;            /* the operations again, this many times */
        uint32_t attrs[3];   /* what a GETATTR asks for */
};

struct fixture {
        struct rpc_context *rpc;
        int peer;
        uint32_t seqid;      /* of the one slot, as the server has it */
        int cached;          /* the server kept the reply for that */
        int runs, status;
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

/* Answers as RFC 8881 2.10.6.1 has it, with only the results up to PUTROOTFH. */
static void serve(struct fixture *f, const struct scenario *sc)
{
        static char request[65536];
        char reply[1024];
        uint32_t marker, size;
        ZDR decoder, encoder;
        struct rpc_msg call = {0}, response = {0};
        COMPOUND4args args = {0};
        COMPOUND4res result = {0};
        nfs_resop4 ops[2] = {0};
        const SEQUENCE4args *seq;
        SEQUENCE4resok *ok = &ops[0].nfs_resop4_u.opsequence.SEQUENCE4res_u.sr_resok4;
        nfsstat4 status = NFS4_OK;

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

        if (seq->sa_sequenceid == f->seqid + 1) {
                f->seqid++;
                f->cached = seq->sa_cachethis;
                f->runs++;
                if (sc->lost) {
                        zdr_destroy(&decoder);
                        return;
                }
        } else {
                CHECK(seq->sa_sequenceid == f->seqid, "%s: wrong sequence id", sc->name);
                if (!f->cached) status = NFS4ERR_RETRY_UNCACHED_REP;
        }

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
        zdr_destroy(&decoder);
}

static void request(struct fixture *f, const struct scenario *sc)
{
        nfs_argop4 ops[128] = {0};
        uint32_t attrs[3];
        COMPOUND4args args = {0};
        uint64_t start = rpc_current_time();
        int i, n = 0;

        ops[n++].argop = OP_SEQUENCE;
        ops[n++].argop = OP_PUTROOTFH;
        for (i = 0; i < sc->lookups; i++) {
                ops[n].argop = OP_LOOKUP;
                ops[n].nfs_argop4_u.oplookup.objname.utf8string_val = "d";
                ops[n++].nfs_argop4_u.oplookup.objname.utf8string_len = 1;
        }
        memcpy(attrs, sc->attrs, sizeof(attrs));
        for (i = 0; i < 2 * (1 + sc->more); i++) {
                nfs_opnum4 op = sc->ops[i % 2];

                if (!op) continue;
                ops[n].argop = op;
                if (op == OP_CREATE) {
                        ops[n].nfs_argop4_u.opcreate.objtype.type = NF4DIR;
                }
                if (op == OP_LOCK || op == OP_LOCKU) {
                        ops[n].nfs_argop4_u.oplock.locktype = WRITE_LT;
                }
                if (op == OP_GETATTR) {
                        ops[n].nfs_argop4_u.opgetattr.attr_request.bitmap4_len = 3;
                        ops[n].nfs_argop4_u.opgetattr.attr_request.bitmap4_val = attrs;
                }
                n++;
        }
        args.argarray.argarray_val = ops;
        args.argarray.argarray_len = n;
        f->status = -1;
        CHECK(rpc_nfs4_compound_task(f->rpc, complete, &args, f),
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
}

static void run(const struct scenario *sc)
{
        struct fixture f = {0};
        sessionid4 session = {1};
        struct timeval timeout = {.tv_sec = 2};
        int pair[2], expected;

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
        f.rpc->nfs4_minorversion = 2;
        f.rpc->nfs4_max_cached = sc->max_cached;
        CHECK(nfs4_session_init(f.rpc, session, 1) == 0, "create session");
        /* Timeouts are scanned once a second: resend then, no reconnect. */
        f.rpc->timeout = 500;
        f.rpc->retrans = 100;

        request(&f, sc);
        CHECK(!!f.cached == sc->kept, "%s: sa_cachethis is %d", sc->name, f.cached);
        CHECK(f.runs == 1, "%s: ran %d times", sc->name, f.runs);
        expected = sc->lost && !sc->kept ? NFS4ERR_RETRY_UNCACHED_REP : NFS4_OK;
        CHECK(f.status == expected, "%s: got %s", sc->name, nfsstat4_to_str(f.status));

        rpc_destroy_context(f.rpc);
        close(f.peer);
        printf("PASS: %s\n", sc->name);
}

int main(void)
{
        static const struct scenario scenarios[] = {
                {"REMOVE, its reply lost", {OP_REMOVE}, 0, 4096, 1, 1},
                {"GETATTR, its reply lost", {OP_GETATTR}, 0, 4096, 0, 1},
                {"OPEN and GETFH", {OP_OPEN, OP_GETFH}, 0, 4096, 1, 0},
                {"COMMIT and CLOSE", {OP_COMMIT, OP_CLOSE}, 0, 4096, 1, 0},
                {"CREATE", {OP_CREATE}, 0, 4096, 1, 0},
                {"SAVEFH and RENAME", {OP_SAVEFH, OP_RENAME}, 0, 4096, 1, 0},
                {"SAVEFH and LINK", {OP_SAVEFH, OP_LINK}, 0, 4096, 1, 0},
                {"SETATTR", {OP_SETATTR}, 0, 4096, 1, 0},
                {"SETATTR and GETATTR", {OP_SETATTR, OP_GETATTR}, 0, 4096, 1, 0, 0,
                 {1u << FATTR4_SIZE, 1u << (FATTR4_OWNER - 32)}},
                {"OPEN and GETFH, three times", {OP_OPEN, OP_GETFH}, 0, 2128, 1, 0, 2},
                {"LOCK", {OP_LOCK}, 0, 4096, 1, 0},
                {"LOCKU", {OP_LOCKU}, 0, 4096, 1, 0},
                /* What Linux nfsd grants, and the most operations libnfs sends. */
                {"REMOVE in a deep path", {OP_REMOVE}, NFS4_MAX_OPS - 3, 2128, 1, 0},
                /* Replies that may not fit, or that nobody needs. */
                {"REMOVE in too deep a path", {OP_REMOVE}, 100, 1024, 0, 0},
                {"REMOVE, nothing is kept", {OP_REMOVE}, 0, 0, 0, 0},
                {"OPEN and READ", {OP_OPEN, OP_READ}, 0, 4096, 0, 0},
                {"READDIR", {OP_READDIR}, 0, 4096, 0, 0},
                {"SETATTR and GETATTR of the ACL", {OP_SETATTR, OP_GETATTR}, 0, 4096, 0, 0, 0,
                 {1u << FATTR4_ACL}},
                {"SETATTR and GETATTR of the security label", {OP_SETATTR, OP_GETATTR}, 0, 4096,
                 0, 0, 0, {0, 0, 1u << (80 - 64)}},
                {"OPEN and GETFH, ten times", {OP_OPEN, OP_GETFH}, 0, 2128, 0, 0, 9},
        };
        size_t i;

        for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
                run(&scenarios[i]);
        }
        return 0;
}
#endif
