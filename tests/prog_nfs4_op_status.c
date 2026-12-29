/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * A server can answer NFS4_OK for the COMPOUND and an error for SETCLIENTID.
 * The error result holds pointers where the client id would have been, and
 * they must not be sent back to the server in SETCLIENTID_CONFIRM.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#ifdef WIN32
int main(void) { return 77; }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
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

#define CLIENTID 0x1122334455667788ULL
#define VERIFIER "verifier"

static nfsstat4 op_status;      /* what the server answers SETCLIENTID with */
static int confirms;            /* SETCLIENTID_CONFIRMs the server has seen */
static int calls, last_status;

static void read_exact(int fd, void *buffer, size_t size)
{
        char *p = buffer;

        while (size) {
                ssize_t count = read(fd, p, size);

                CHECK(count > 0);
                p += count;
                size -= (size_t)count;
        }
}

static void compound(COMPOUND4args *args, COMPOUND4res *res, nfs_resop4 *op)
{
        nfs_argop4 *arg = args->argarray.argarray_val;
        SETCLIENTID4res *scid = &op->nfs_resop4_u.opsetclientid;
        SETCLIENTID_CONFIRM4args *confirm;

        CHECK(args->argarray.argarray_len == 1);
        op->resop = arg->argop;
        res->resarray.resarray_val = op;
        res->resarray.resarray_len = 1;

        switch (arg->argop) {
        case OP_SETCLIENTID:
                scid->status = op_status;
                if (op_status == NFS4_OK) {
                        SETCLIENTID4resok *ok = &scid->SETCLIENTID4res_u.resok4;

                        ok->clientid = CLIENTID;
                        memcpy(ok->setclientid_confirm, VERIFIER,
                               NFS4_VERIFIER_SIZE);
                } else {
                        clientaddr4 *used = &scid->SETCLIENTID4res_u.client_using;

                        used->r_netid = "tcp";
                        used->r_addr = "127.0.0.1.8.1";
                }
                break;
        case OP_SETCLIENTID_CONFIRM:
                confirm = &arg->nfs_argop4_u.opsetclientid_confirm;
                confirms++;
                CHECK(confirm->clientid == CLIENTID);
                CHECK(!memcmp(confirm->setclientid_confirm, VERIFIER,
                              NFS4_VERIFIER_SIZE));
                /* Seen what we came for, so end the mount here. */
                op->nfs_resop4_u.opsetclientid_confirm.status = NFS4ERR_ACCESS;
                res->status = NFS4ERR_ACCESS;
                break;
        default:
                CHECK(!"unexpected NFSv4 operation");
        }
}

static void serve(struct rpc_context *rpc, int peer)
{
        static uint32_t request[1024], reply[1024];
        struct rpc_msg call, msg;
        COMPOUND4args args;
        COMPOUND4res res;
        nfs_resop4 op;
        uint32_t size;
        ZDR in, out;

        read_exact(peer, &size, 4);
        size = ntohl(size) & 0x7fffffffu;
        CHECK(size <= sizeof(request));
        read_exact(peer, request, size);

        memset(&call, 0, sizeof(call));
        memset(&msg, 0, sizeof(msg));
        memset(&args, 0, sizeof(args));
        memset(&res, 0, sizeof(res));
        memset(&op, 0, sizeof(op));
        zdrmem_create(&in, (char *)request, size, ZDR_DECODE);
        CHECK(zdr_callmsg(rpc, &in, &call));

        msg.xid = call.xid;
        msg.direction = REPLY;
        msg.body.rbody.stat = MSG_ACCEPTED;
        msg.body.rbody.reply.areply.stat = SUCCESS;
        if (call.body.cbody.proc == NFSPROC4_COMPOUND) {
                CHECK(zdr_COMPOUND4args(&in, &args));
                compound(&args, &res, &op);
                msg.body.rbody.reply.areply.reply_data.results.where =
                        (char *)&res;
                msg.body.rbody.reply.areply.reply_data.results.proc =
                        (zdrproc_t)zdr_COMPOUND4res;
        } else {
                msg.body.rbody.reply.areply.reply_data.results.proc =
                        (zdrproc_t)zdr_void;
        }

        zdrmem_create(&out, (char *)&reply[1], sizeof(reply) - 4, ZDR_ENCODE);
        CHECK(zdr_replymsg(rpc, &out, &msg));
        size = zdr_getpos(&out);
        reply[0] = htonl(size | 0x80000000u);
        CHECK(write(peer, reply, size + 4) == (ssize_t)size + 4);
        zdr_destroy(&out);
        zdr_destroy(&in);
}

static void mount_cb(int status, struct nfs_context *nfs, void *data,
                     void *private_data)
{
        (void)nfs;
        (void)data;
        (void)private_data;
        calls++;
        last_status = status;
}

static void try_mount(nfsstat4 status)
{
        struct nfs_context *nfs = nfs_init_context();
        struct sockaddr_in sin;
        socklen_t len = sizeof(sin);
        struct pollfd pfd[2];
        int listener, peer = -1, i;

        op_status = status;
        confirms = calls = 0;

        CHECK(nfs != NULL);
        listener = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(listener >= 0);
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(listener, (struct sockaddr *)&sin, sizeof(sin)) == 0);
        CHECK(listen(listener, 1) == 0);
        CHECK(getsockname(listener, (struct sockaddr *)&sin, &len) == 0);

        CHECK(nfs_set_version(nfs, NFS_V4) == 0);
        nfs_set_nfsport(nfs, ntohs(sin.sin_port));
        nfs_set_autoreconnect(nfs, 0);
        CHECK(nfs_mount_async(nfs, "127.0.0.1", "/", mount_cb, NULL) == 0);

        for (i = 0; i < 100 && calls == 0; i++) {
                pfd[0].fd = nfs_get_fd(nfs);
                pfd[0].events = nfs_which_events(nfs);
                pfd[1].fd = peer < 0 ? listener : peer;
                pfd[1].events = POLLIN;
                pfd[0].revents = pfd[1].revents = 0;
                CHECK(poll(pfd, 2, 2000) > 0);
                if (pfd[0].revents) {
                        CHECK(nfs_service(nfs, pfd[0].revents) == 0);
                }
                if (pfd[1].revents & POLLIN) {
                        if (peer < 0) {
                                peer = accept(listener, NULL, NULL);
                                CHECK(peer >= 0);
                        } else {
                                serve(nfs_get_rpc_context(nfs), peer);
                        }
                }
        }
        CHECK(calls == 1);

        nfs_destroy_context(nfs);
        close(peer);
        close(listener);
}

int main(void)
{
        /* The client confirms the client id that the server gave it. */
        try_mount(NFS4_OK);
        CHECK(confirms == 1);
        CHECK(last_status == nfsstat4_to_errno(NFS4ERR_ACCESS));

        /* It has none to confirm when SETCLIENTID failed. */
        try_mount(NFS4ERR_CLID_INUSE);
        CHECK(confirms == 0);
        CHECK(last_status == nfsstat4_to_errno(NFS4ERR_CLID_INUSE));

        puts("PASS: NFSv4 operation status");
        return 0;
}
#endif
