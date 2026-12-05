/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * When the server rejects the first NFSv4 call at the RPC level, the error of
 * the failed mount must say why. A mount with an RPCSEC_GSSv3 label but without
 * krb5 must fail too, even if the server accepts the call, not carry on without
 * the label. Runs against a forked server on TCP loopback.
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
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-private.h"

#define CHECK(expr, ...) do { if (!(expr)) { \
        fprintf(stderr, "FAIL: " __VA_ARGS__); fputc('\n', stderr); exit(1); \
} } while (0)

struct scenario {
        const char *name;
        int reply_stat;      /* MSG_ACCEPTED or MSG_DENIED */
        int accept_stat;     /* why an accepted call fails all the same */
        const char *reason;  /* what the mount error has to say */
        const char *label;   /* RPCSEC_GSSv3 label to ask for, or NULL */
};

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

/* Reject the NULL call that opens the mount, then wait to be killed. */
static void serve(int listener, const struct scenario *sc)
{
        struct rpc_context *rpc = rpc_init_context();
        char request[1024], wire[1024];
        uint32_t marker, size;
        struct rpc_msg call, reply;
        ZDR in, out;
        int fd;

        CHECK(rpc != NULL, "create RPC context");
        fd = accept(listener, NULL, NULL);
        CHECK(fd >= 0, "accept: %s", strerror(errno));
        CHECK(transfer(fd, &marker, 4, 0) == 0, "read record marker");
        marker = ntohl(marker);
        CHECK(marker & 0x80000000u, "fragmented request not expected");
        size = marker & 0x7fffffffu;
        CHECK(size <= sizeof(request), "oversized RPC request");
        CHECK(transfer(fd, request, size, 0) == 0, "read RPC call");

        memset(&call, 0, sizeof(call));
        zdrmem_create(&in, request, size, ZDR_DECODE);
        CHECK(zdr_callmsg(rpc, &in, &call), "decode RPC call");
        CHECK(call.body.cbody.prog == NFS4_PROGRAM &&
              call.body.cbody.proc == NFSPROC4_NULL, "not the NFSv4 NULL call");

        memset(&reply, 0, sizeof(reply));
        reply.xid = call.xid;
        reply.direction = REPLY;
        reply.body.rbody.stat = sc->reply_stat;
        if (sc->reply_stat == MSG_DENIED) {
                reply.body.rbody.reply.rreply.stat = AUTH_ERROR;
                reply.body.rbody.reply.rreply.reject_data.stat = AUTH_TOOWEAK;
        } else {
                struct accepted_reply *ar = &reply.body.rbody.reply.areply;

                ar->stat = sc->accept_stat;
                if (sc->accept_stat == SUCCESS) {
                        ar->reply_data.results.proc = (zdrproc_t)zdr_void;
                } else {
                        ar->reply_data.mismatch_info.low = 3;
                        ar->reply_data.mismatch_info.high = 3;
                }
        }
        zdrmem_create(&out, wire + 4, sizeof(wire) - 4, ZDR_ENCODE);
        CHECK(zdr_replymsg(rpc, &out, &reply), "encode RPC reply");
        size = zdr_getpos(&out);
        marker = htonl(size | 0x80000000u);
        memcpy(wire, &marker, 4);
        CHECK(transfer(fd, wire, size + 4, 1) == 0, "write RPC reply");

        for (;;) {
                pause();
        }
}

static pid_t start_server(int *port, const struct scenario *sc)
{
        struct sockaddr_in sin;
        socklen_t len = sizeof(sin);
        int listener;
        pid_t pid;

        listener = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(listener >= 0, "socket: %s", strerror(errno));
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(listener, (struct sockaddr *)&sin, sizeof(sin)) == 0,
              "bind: %s", strerror(errno));
        CHECK(listen(listener, 16) == 0, "listen: %s", strerror(errno));
        CHECK(getsockname(listener, (struct sockaddr *)&sin, &len) == 0,
              "getsockname: %s", strerror(errno));
        *port = ntohs(sin.sin_port);

        pid = fork();
        CHECK(pid >= 0, "fork: %s", strerror(errno));
        if (pid == 0) {
                alarm(60);
                serve(listener, sc);
        }
        close(listener);
        return pid;
}

static pid_t server;

/* Do not leave the server behind when a CHECK fails. It is 0 in the server. */
static void stop_server(void)
{
        if (server > 0) {
                kill(server, SIGKILL);
        }
}

static void run(const struct scenario *sc, int version)
{
        const char *dialect = version == NFS_V4 ? "NFSv4.0" : "NFSv4.2";
        struct nfs_context *nfs = nfs_init_context();
        int port, status;
        pid_t pid;

        CHECK(nfs != NULL, "create NFS context");
        CHECK(nfs_set_version(nfs, version) == 0, "%s", nfs_get_error(nfs));
        if (sc->label) {
                CHECK(nfs_set_gss3_label(nfs, sc->label) == 0, "%s",
                      nfs_get_error(nfs));
        }
        server = start_server(&port, sc);
        nfs_set_nfsport(nfs, port);

        CHECK(nfs_mount(nfs, "127.0.0.1", "/export") != 0,
              "%s, %s: the mount succeeded", sc->name, dialect);
        CHECK(strstr(nfs_get_error(nfs), sc->reason) != NULL,
              "%s, %s: the mount error is \"%s\"", sc->name, dialect,
              nfs_get_error(nfs));
        nfs_destroy_context(nfs);

        pid = server;
        server = 0;
        kill(pid, SIGKILL);
        CHECK(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status),
              "%s, %s: the server failed", sc->name, dialect);
        printf("PASS: %s, %s\n", sc->name, dialect);
}

int main(void)
{
        static const struct scenario scenarios[] = {
                {"program unavailable", MSG_ACCEPTED, PROG_UNAVAIL,
                 "Server responded: Program not available", NULL},
                {"version mismatch", MSG_ACCEPTED, PROG_MISMATCH,
                 "Server responded: Program version mismatch", NULL},
                {"call denied", MSG_DENIED, 0,
                 "RPC call rejected by the server: AUTH_TOOWEAK", NULL},
#ifdef HAVE_LIBKRB5
                {"label without krb5", MSG_ACCEPTED, SUCCESS,
                 "assertions need sec=krb5i or sec=krb5p", "a_u:a_r:a_t:s0"},
#endif
        };
        size_t i;

        alarm(60);
        atexit(stop_server);
        for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
                run(&scenarios[i], NFS_V4);
#ifdef HAVE_NFS4_2
                run(&scenarios[i], NFS_V4_2);
#endif
        }
        return 0;
}
#endif /* WIN32 */
