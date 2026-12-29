/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * NFSv4.1 client identity and RECLAIM_COMPLETE, against a forked server on
 * TCP loopback that keeps client records as RFC 8881 18.35.4 and 18.51.4 say.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#ifdef WIN32
int main(void) { return 77; }
#else
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-private.h"

#define CHECK(x) do { if (!(x)) { \
        fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); exit(1); \
} } while (0)

#ifndef HAVE_NFS4_2
int main(void) { return 77; }
#else

#define MAX_CLIENTS 4096

struct client {
        char owner[128];
        uint32_t owner_len;
        verifier4 verifier;
        int confirmed, reclaimed, session;
};

static struct client clients[MAX_CLIENTS];
static int nclients;

/* Shared with the parent */
struct counters {
        int rejoined;   /* EXCHANGE_IDs that matched a confirmed record */
        int destroyed;  /* clients released by DESTROY_CLIENTID */
};
static struct counters *counters;

static int transfer(int fd, void *buf, size_t size, int writing)
{
        char *p = buf;

        while (size) {
                ssize_t n = writing ? write(fd, p, size) : read(fd, p, size);

                if (n < 0 && errno == EINTR) {
                        continue;
                }
                if (n <= 0) {
                        return -1;
                }
                p += n;
                size -= (size_t)n;
        }
        return 0;
}

static void exchange_id(EXCHANGE_ID4args *a, EXCHANGE_ID4resok *ok)
{
        client_owner4 *co = &a->eia_clientowner;
        int i;

        CHECK(co->co_ownerid.co_ownerid_len <= sizeof(clients[0].owner));
        for (i = 0; i < nclients; i++) {
                if (clients[i].owner_len == co->co_ownerid.co_ownerid_len &&
                    !memcmp(clients[i].owner, co->co_ownerid.co_ownerid_val,
                            clients[i].owner_len) &&
                    !memcmp(clients[i].verifier, co->co_verifier,
                            sizeof(verifier4))) {
                        break;
                }
        }
        if (i == nclients) {
                CHECK(nclients < MAX_CLIENTS);
                memcpy(clients[i].owner, co->co_ownerid.co_ownerid_val,
                       co->co_ownerid.co_ownerid_len);
                clients[i].owner_len = co->co_ownerid.co_ownerid_len;
                memcpy(clients[i].verifier, co->co_verifier, sizeof(verifier4));
                nclients++;
        } else if (clients[i].confirmed) {
                counters->rejoined++;
                ok->eir_flags = EXCHGID4_FLAG_CONFIRMED_R;
        }
        ok->eir_clientid = i + 1;
        ok->eir_sequenceid = 1;
        ok->eir_state_protect.spr_how = SP4_NONE;
        ok->eir_server_owner.so_major_id.so_major_id_len = 4;
        ok->eir_server_owner.so_major_id.so_major_id_val = "fake";
}

/* Answer one COMPOUND. Returns -1 once the client has closed the socket. */
static int serve_one(struct rpc_context *rpc, int fd)
{
        static const char root[] = "root";
        /* maxread and maxwrite, the only attributes the mount parses */
        static char rwmax[16] = { 0, 0, 0, 0, 0, 1, 0, 0,
                                  0, 0, 0, 0, 0, 1, 0, 0 };
        char request[8192], wire[8192];
        uint32_t marker, size, i;
        struct rpc_msg call, reply;
        COMPOUND4args args;
        COMPOUND4res result;
        nfs_resop4 ops[16];
        zdrproc_t reply_proc = (zdrproc_t)zdr_COMPOUND4res;
        int session_client = -1, at_root = 0;
        ZDR in, out;

        if (transfer(fd, &marker, 4, 0) < 0) {
                return -1;
        }
        marker = ntohl(marker);
        CHECK(marker & 0x80000000u);
        size = marker & 0x7fffffffu;
        CHECK(size <= sizeof(request));
        CHECK(transfer(fd, request, size, 0) == 0);

        memset(&call, 0, sizeof(call));
        memset(&args, 0, sizeof(args));
        memset(&result, 0, sizeof(result));
        memset(ops, 0, sizeof(ops));
        zdrmem_create(&in, request, size, ZDR_DECODE);
        CHECK(zdr_callmsg(rpc, &in, &call));
        CHECK(call.body.cbody.prog == NFS4_PROGRAM);
        if (call.body.cbody.proc == NFSPROC4_NULL) {
                /* The ping before the mount, answered with an empty body. */
                reply_proc = (zdrproc_t)zdr_void;
        } else {
                CHECK(zdr_COMPOUND4args(&in, &args));
                CHECK(args.minorversion == 1);
                CHECK(args.argarray.argarray_len <= 16);
        }

        for (i = 0; i < args.argarray.argarray_len; i++) {
                nfs_argop4 *arg = &args.argarray.argarray_val[i];
                nfs_resop4 *res = &ops[i];
                nfsstat4 status = NFS4_OK;

                res->resop = arg->argop;
                switch (arg->argop) {
                case OP_EXCHANGE_ID:
                        exchange_id(&arg->nfs_argop4_u.opexchangeid,
                                    &res->nfs_resop4_u.opexchangeid.EXCHANGE_ID4res_u.eir_resok4);
                        break;
                case OP_CREATE_SESSION: {
                        CREATE_SESSION4args *a = &arg->nfs_argop4_u.opcreatesession;
                        CREATE_SESSION4resok *ok = &res->nfs_resop4_u.opcreatesession.CREATE_SESSION4res_u.csr_resok4;
                        int c = (int)a->csa_clientid - 1;

                        CHECK(c >= 0 && c < nclients);
                        clients[c].confirmed = 1;
                        clients[c].session = 1;
                        memcpy(ok->csr_sessionid, &c, sizeof(c));
                        ok->csr_sequence = a->csa_sequence;
                        ok->csr_fore_chan_attrs = a->csa_fore_chan_attrs;
                        ok->csr_back_chan_attrs = a->csa_back_chan_attrs;
                        break;
                }
                case OP_SEQUENCE: {
                        SEQUENCE4args *a = &arg->nfs_argop4_u.opsequence;
                        SEQUENCE4resok *ok = &res->nfs_resop4_u.opsequence.SEQUENCE4res_u.sr_resok4;

                        memcpy(&session_client, a->sa_sessionid,
                               sizeof(session_client));
                        CHECK(session_client >= 0 && session_client < nclients);
                        memcpy(ok->sr_sessionid, a->sa_sessionid,
                               sizeof(sessionid4));
                        ok->sr_sequenceid = a->sa_sequenceid;
                        ok->sr_slotid = a->sa_slotid;
                        ok->sr_highest_slotid = a->sa_highest_slotid;
                        ok->sr_target_highest_slotid = a->sa_highest_slotid;
                        break;
                }
                case OP_RECLAIM_COMPLETE:
                        CHECK(session_client >= 0);
                        if (clients[session_client].reclaimed) {
                                status = NFS4ERR_COMPLETE_ALREADY;
                        }
                        clients[session_client].reclaimed = 1;
                        res->nfs_resop4_u.opreclaimcomplete.rcr_status = status;
                        break;
                case OP_DESTROY_SESSION: {
                        int c;

                        memcpy(&c, arg->nfs_argop4_u.opdestroysession.dsa_sessionid,
                               sizeof(c));
                        CHECK(c >= 0 && c < nclients);
                        clients[c].session = 0;
                        break;
                }
                case OP_DESTROY_CLIENTID: {
                        int c = (int)arg->nfs_argop4_u.opdestroyclientid.dca_clientid - 1;

                        /* With a SEQUENCE in front it would be CLIENTID_BUSY */
                        CHECK(args.argarray.argarray_len == 1);
                        CHECK(c >= 0 && c < nclients);
                        if (clients[c].session) {
                                status = NFS4ERR_CLIENTID_BUSY;
                        } else {
                                clients[c].owner_len = 0;
                                counters->destroyed++;
                        }
                        res->nfs_resop4_u.opdestroyclientid.dcr_status = status;
                        break;
                }
                case OP_PUTROOTFH:
                        at_root = 1;
                        break;
                case OP_PUTFH:
                        break;
                case OP_LOOKUP: {
                        component4 *name = &arg->nfs_argop4_u.oplookup.objname;

                        if (!at_root || name->utf8string_len != 6 ||
                            memcmp(name->utf8string_val, "export", 6)) {
                                status = NFS4ERR_NOENT;
                        }
                        res->nfs_resop4_u.oplookup.status = status;
                        break;
                }
                case OP_GETATTR: {
                        fattr4 *fa = &res->nfs_resop4_u.opgetattr.GETATTR4res_u.resok4.obj_attributes;

                        fa->attr_vals.attrlist4_len = sizeof(rwmax);
                        fa->attr_vals.attrlist4_val = rwmax;
                        break;
                }
                case OP_GETFH: {
                        nfs_fh4 *fh = &res->nfs_resop4_u.opgetfh.GETFH4res_u.resok4.object;

                        fh->nfs_fh4_len = sizeof(root) - 1;
                        fh->nfs_fh4_val = (char *)root;
                        break;
                }
                default:
                        fprintf(stderr, "server: unexpected op %d\n",
                                arg->argop);
                        exit(2);
                }
                result.resarray.resarray_len = i + 1;
                if (status != NFS4_OK) {
                        result.status = status;
                        break;
                }
        }
        result.resarray.resarray_val = ops;

        memset(&reply, 0, sizeof(reply));
        reply.xid = call.xid;
        reply.direction = REPLY;
        reply.body.rbody.stat = MSG_ACCEPTED;
        reply.body.rbody.reply.areply.stat = SUCCESS;
        reply.body.rbody.reply.areply.reply_data.results.where = (char *)&result;
        reply.body.rbody.reply.areply.reply_data.results.proc = reply_proc;
        /* One write, or Nagle and delayed ACK stall every reply by 40 ms */
        zdrmem_create(&out, wire + 4, sizeof(wire) - 4, ZDR_ENCODE);
        CHECK(zdr_replymsg(rpc, &out, &reply));
        size = zdr_getpos(&out);
        marker = htonl(size | 0x80000000u);
        memcpy(wire, &marker, 4);
        CHECK(transfer(fd, wire, size + 4, 1) == 0);
        zdr_destroy(&out);
        zdr_destroy(&in);
        return 0;
}

static void serve(int listener)
{
        struct rpc_context *rpc = rpc_init_context();

        CHECK(rpc != NULL);
        for (;;) {
                int fd = accept(listener, NULL, NULL);

                if (fd < 0 && errno == EINTR) {
                        continue;
                }
                CHECK(fd >= 0);
                while (serve_one(rpc, fd) == 0) {
                        ;
                }
                close(fd);
        }
}

static pid_t start_server(int *port)
{
        struct sockaddr_in sin;
        socklen_t len = sizeof(sin);
        int listener;
        pid_t pid;

        listener = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(listener >= 0);
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(listener, (struct sockaddr *)&sin, sizeof(sin)) == 0);
        CHECK(listen(listener, 16) == 0);
        CHECK(getsockname(listener, (struct sockaddr *)&sin, &len) == 0);
        *port = ntohs(sin.sin_port);

        pid = fork();
        CHECK(pid >= 0);
        if (pid == 0) {
                alarm(60);
                serve(listener);
        }
        close(listener);
        return pid;
}

static struct nfs_context *new_context(int port)
{
        struct nfs_context *nfs = nfs_init_context();

        CHECK(nfs != NULL);
        CHECK(nfs_set_version(nfs, NFS_V4_1) == 0);
        nfs_set_nfsport(nfs, port);
        return nfs;
}

/* A context created right after another is destroyed is a new client. */
static int test_back_to_back(int port)
{
        int i, failed = 0;

        counters->rejoined = 0;
        for (i = 0; i < 1000; i++) {
                struct nfs_context *nfs = new_context(port);

                if (nfs_mount(nfs, "127.0.0.1", "/export") != 0) {
                        if (failed++ == 0) {
                                fprintf(stderr, "round %d: %s\n", i,
                                        nfs_get_error(nfs));
                        }
                }
                nfs_destroy_context(nfs);
        }
        printf("back to back: %d of 1000 mounts failed, %d joined an "
               "earlier context's client\n", failed, counters->rejoined);
        return failed == 0 && counters->rejoined == 0;
}

/* Unmount releases the session and then the client. */
static int test_umount(int port)
{
        int i, failed = 0;

        counters->destroyed = 0;
        for (i = 0; i < 100; i++) {
                struct nfs_context *nfs = new_context(port);

                if (nfs_mount(nfs, "127.0.0.1", "/export") != 0 ||
                    nfs_umount(nfs) != 0) {
                        failed++;
                }
                nfs_destroy_context(nfs);
        }
        printf("umount: %d of 100 failed, %d clients destroyed\n", failed,
               counters->destroyed);
        return failed == 0 && counters->destroyed == 100;
}

/* A mount that failed can be tried again, as the client it already is. */
static int test_retry(int port)
{
        struct nfs_context *nfs = new_context(port);
        int first, second;

        counters->rejoined = 0;
        first = nfs_mount(nfs, "127.0.0.1", "/missing");
        second = nfs_mount(nfs, "127.0.0.1", "/export");
        if (second != 0) {
                fprintf(stderr, "retry: %s\n", nfs_get_error(nfs));
        }
        nfs_destroy_context(nfs);
        printf("retry: first mount %d, second mount %d, %d joined the "
               "client of the first\n", first, second, counters->rejoined);
        return first == -ENOENT && second == 0 && counters->rejoined == 1;
}

/* A context that was unmounted can be mounted again. */
static int test_remount(int port)
{
        struct nfs_context *nfs = new_context(port);
        int i, failed = 0;

        counters->destroyed = 0;
        for (i = 0; i < 3; i++) {
                if (nfs_mount(nfs, "127.0.0.1", "/export") != 0 ||
                    nfs_umount(nfs) != 0) {
                        fprintf(stderr, "remount: %s\n", nfs_get_error(nfs));
                        failed++;
                }
        }
        nfs_destroy_context(nfs);
        printf("remount: %d of 3 failed, %d clients destroyed\n", failed,
               counters->destroyed);
        return failed == 0 && counters->destroyed == 3;
}

static pid_t server;

/* Do not leave the server behind when a CHECK fails */
static void stop_server(void)
{
        if (server > 0) {
                kill(server, SIGKILL);
        }
}

int main(void)
{
        int port, status, ok;
        pid_t pid;

        alarm(60);
        counters = mmap(NULL, sizeof(*counters), PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        CHECK(counters != MAP_FAILED);
        server = start_server(&port);
        atexit(stop_server);

        ok = test_back_to_back(port);
        ok = test_umount(port) && ok;
        ok = test_retry(port) && ok;
        ok = test_remount(port) && ok;

        pid = server;
        server = 0;
        kill(pid, SIGKILL);
        CHECK(waitpid(pid, &status, 0) == pid);
        CHECK(WIFSIGNALED(status));
        printf("%s\n", ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
}
#endif /* HAVE_NFS4_2 */
#endif /* WIN32 */
