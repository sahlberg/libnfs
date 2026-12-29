/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * An NFSv3 mount also mounts the exports nested below it. One that the server
 * refuses must not fail the mount. Runs against a forked server on TCP
 * loopback that answers MOUNT and NFS on one port.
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
#include <poll.h>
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
#include "libnfs-raw-mount.h"

#define CHECK(expr, ...) do { if (!(expr)) { \
        fprintf(stderr, "FAIL: " __VA_ARGS__); fputc('\n', stderr); exit(1); \
} } while (0)

/* MNT3_OK, but with an empty file handle */
#define NO_HANDLE (-1)
/* The MNT call is rejected with PROG_UNAVAIL */
#define NO_PROGRAM (-2)

static const char *const nested[] = {"/a/b", "/a/c"};

struct scenario {
        const char *name;
        int status[2];        /* what MNT of /a/b and of /a/c answers */
        const char *visible;  /* the nested export a successful mount shows */
        const char *error;    /* what a failed mount has to say */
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

static int serve_one(struct rpc_context *rpc, int fd, const struct scenario *sc)
{
        static char request[1024], wire[1024];
        uint32_t marker, size, prog, proc;
        struct rpc_msg call, reply;
        zdrproc_t reply_proc = (zdrproc_t)zdr_void;
        exportnode list[2] = {{(char *)nested[0], NULL, &list[1]},
                              {(char *)nested[1], NULL, NULL}};
        exports head = list;
        dirpath path = NULL;
        mountres3 mnt;
        GETATTR3args fh;
        GETATTR3res attr;
        FSINFO3res fsinfo;
        LOOKUP3res lookup;
        void *result = NULL;
        int accept_stat = SUCCESS;
        ZDR in, out;
        int i;

        if (transfer(fd, &marker, 4, 0)) {
                return -1;
        }
        marker = ntohl(marker);
        CHECK(marker & 0x80000000u, "fragmented request not expected");
        size = marker & 0x7fffffffu;
        CHECK(size <= sizeof(request), "oversized RPC request");
        CHECK(transfer(fd, request, size, 0) == 0, "read RPC call");

        memset(&call, 0, sizeof(call));
        zdrmem_create(&in, request, size, ZDR_DECODE);
        CHECK(zdr_callmsg(rpc, &in, &call), "decode RPC call");
        prog = call.body.cbody.prog;
        proc = call.body.cbody.proc;

        if (proc == 0) {
                /* NULL, of either program */
        } else if (prog == MOUNT_PROGRAM && proc == MOUNT3_MNT) {
                fhandle3 *handle = &mnt.mountres3_u.mountinfo.fhandle;

                /* The file handle of an export is its path */
                CHECK(zdr_dirpath(&in, &path), "decode MNT");
                memset(&mnt, 0, sizeof(mnt));
                handle->fhandle3_len = strlen(path);
                handle->fhandle3_val = path;
                for (i = 0; i < 2; i++) {
                        if (strcmp(path, nested[i])) {
                                continue;
                        }
                        if (sc->status[i] == NO_HANDLE) {
                                handle->fhandle3_len = 0;
                        } else if (sc->status[i] == NO_PROGRAM) {
                                accept_stat = PROG_UNAVAIL;
                        } else {
                                mnt.fhs_status = sc->status[i];
                        }
                }
                result = &mnt;
                reply_proc = (zdrproc_t)zdr_mountres3;
        } else if (prog == MOUNT_PROGRAM && proc == MOUNT3_EXPORT) {
                result = &head;
                reply_proc = (zdrproc_t)zdr_exports;
        } else if (prog == MOUNT_PROGRAM && proc == MOUNT3_UMNT) {
                /* void */
        } else if (prog == NFS_PROGRAM && proc == NFS3_LOOKUP) {
                /* Anything that is looked up has the file handle "L" */
                memset(&lookup, 0, sizeof(lookup));
                lookup.LOOKUP3res_u.resok.object.data.data_len = 1;
                lookup.LOOKUP3res_u.resok.object.data.data_val = "L";
                result = &lookup;
                reply_proc = (zdrproc_t)zdr_LOOKUP3res;
        } else if (prog == NFS_PROGRAM && proc == NFS3_FSINFO) {
                memset(&fsinfo, 0, sizeof(fsinfo));
                result = &fsinfo;
                reply_proc = (zdrproc_t)zdr_FSINFO3res;
        } else if (prog == NFS_PROGRAM && proc == NFS3_GETATTR) {
                fattr3 *fa = &attr.GETATTR3res_u.resok.obj_attributes;

                /* The last byte of a file handle is its fileid */
                memset(&fh, 0, sizeof(fh));
                CHECK(zdr_GETATTR3args(&in, &fh) && fh.object.data.data_len,
                      "decode GETATTR");
                memset(&attr, 0, sizeof(attr));
                fa->type = NF3DIR;
                fa->fileid = fh.object.data.data_val[fh.object.data.data_len - 1];
                result = &attr;
                reply_proc = (zdrproc_t)zdr_GETATTR3res;
        } else {
                fprintf(stderr, "server: unexpected call %u of program %u\n",
                        proc, prog);
                exit(2);
        }

        memset(&reply, 0, sizeof(reply));
        reply.xid = call.xid;
        reply.direction = REPLY;
        reply.body.rbody.stat = MSG_ACCEPTED;
        reply.body.rbody.reply.areply.stat = accept_stat;
        reply.body.rbody.reply.areply.reply_data.results.where = result;
        reply.body.rbody.reply.areply.reply_data.results.proc = reply_proc;
        /* One write, or Nagle and delayed ACK stall every reply by 40 ms */
        zdrmem_create(&out, wire + 4, sizeof(wire) - 4, ZDR_ENCODE);
        CHECK(zdr_replymsg(rpc, &out, &reply), "encode RPC reply");
        size = zdr_getpos(&out);
        marker = htonl(size | 0x80000000u);
        memcpy(wire, &marker, 4);
        CHECK(transfer(fd, wire, size + 4, 1) == 0, "write RPC reply");
        zdr_destroy(&out);
        zdr_destroy(&in);
        return 0;
}

static void serve(int listener, const struct scenario *sc)
{
        struct rpc_context *rpc = rpc_init_context();

        CHECK(rpc != NULL, "create RPC context");
        for (;;) {
                int fd = accept(listener, NULL, NULL);

                if (fd < 0 && errno == EINTR) {
                        continue;
                }
                CHECK(fd >= 0, "accept: %s", strerror(errno));
                while (serve_one(rpc, fd, sc) == 0) {
                        ;
                }
                close(fd);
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

static void run(const struct scenario *sc)
{
        struct nfs_context *nfs = nfs_init_context();
        struct nfs_stat_64 st;
        int port, status;
        pid_t pid;

        CHECK(nfs != NULL, "create NFS context");
        CHECK(nfs_set_version(nfs, NFS_V3) == 0, "%s", nfs_get_error(nfs));
        server = start_server(&port, sc);
        nfs_set_mountport(nfs, port);
        nfs_set_nfsport(nfs, port);

        if (sc->error) {
                CHECK(nfs_mount(nfs, "127.0.0.1", "/a") != 0,
                      "%s: the mount succeeded", sc->name);
                CHECK(strstr(nfs_get_error(nfs), sc->error) != NULL,
                      "%s: the mount error is \"%s\"", sc->name,
                      nfs_get_error(nfs));
        } else {
                CHECK(nfs_mount(nfs, "127.0.0.1", "/a") == 0,
                      "%s: %s", sc->name, nfs_get_error(nfs));
                CHECK(nfs_stat64(nfs, sc->visible, &st) == 0,
                      "%s: %s", sc->name, nfs_get_error(nfs));
                CHECK(st.nfs_ino == (uint64_t)sc->visible[1],
                      "%s: %s is not the nested export", sc->name,
                      sc->visible);
        }
        nfs_destroy_context(nfs);

        pid = server;
        server = 0;
        kill(pid, SIGKILL);
        CHECK(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status),
              "%s: the server failed", sc->name);
        printf("PASS: %s\n", sc->name);
}

/* A second mount must not use the nested exports that the first one found. */
static void run_remount(void)
{
        static const struct scenario sc = {"remount", {MNT3_OK, MNT3_OK},
                                           NULL, NULL};
        struct nfs_context *nfs = nfs_init_context();
        struct nfs_stat_64 st;
        int port;
        pid_t pid;

        CHECK(nfs != NULL, "create NFS context");
        CHECK(nfs_set_version(nfs, NFS_V3) == 0, "%s", nfs_get_error(nfs));
        server = start_server(&port, &sc);
        nfs_set_mountport(nfs, port);
        nfs_set_nfsport(nfs, port);

        CHECK(nfs_mount(nfs, "127.0.0.1", "/a") == 0, "%s", nfs_get_error(nfs));
        CHECK(nfs_stat64(nfs, "/b", &st) == 0 && st.nfs_ino == 'b',
              "/b is not the nested export");
        CHECK(nfs_umount(nfs) == 0, "%s", nfs_get_error(nfs));
        CHECK(nfs_mount(nfs, "127.0.0.1", "/x") == 0, "%s", nfs_get_error(nfs));
        CHECK(nfs_stat64(nfs, "/b", &st) == 0, "%s", nfs_get_error(nfs));
        CHECK(st.nfs_ino == 'L', "/b is the export of the first mount");
        nfs_destroy_context(nfs);

        pid = server;
        server = 0;
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        printf("PASS: %s\n", sc.name);
}

#ifdef HAVE_MULTITHREADING
static void umount_cb(int status, struct nfs_context *nfs, void *data,
                      void *private_data)
{
        (void)nfs;
        (void)data;
        *(int *)private_data = status ? status : 1;
}

/*
 * With a service thread, an unmount must leave the connection to it. There is
 * no thread here, so that nothing else can touch the connection.
 */
static void run_umount_mt(void)
{
        static const struct scenario sc = {"umount from another thread",
                                           {MNT3_OK, MNT3_OK}, NULL, NULL};
        struct nfs_context *nfs = nfs_init_context();
        int port, i, connected, called = 0;
        pid_t pid;

        CHECK(nfs != NULL, "create NFS context");
        CHECK(nfs_set_version(nfs, NFS_V3) == 0, "%s", nfs_get_error(nfs));
        server = start_server(&port, &sc);
        nfs_set_mountport(nfs, port);
        nfs_set_nfsport(nfs, port);
        CHECK(nfs_mount(nfs, "127.0.0.1", "/a") == 0, "%s", nfs_get_error(nfs));

        nfs->rpc->multithreading_enabled = 1;
        CHECK(nfs_umount_async(nfs, umount_cb, &called) == 0, "%s",
              nfs_get_error(nfs));
        connected = nfs->rpc->is_connected;
        for (i = 0; i < 1000 && !called; i++) {
                struct pollfd pfd = {nfs_get_fd(nfs), nfs_which_events(nfs), 0};

                CHECK(poll(&pfd, 1, 10) >= 0, "poll: %s", strerror(errno));
                CHECK(nfs_service(nfs, pfd.revents) == 0, "%s",
                      nfs_get_error(nfs));
        }
        CHECK(called == 1, "the unmount returned %d", called);
        CHECK(connected, "the caller of the unmount closed the connection");
        nfs->rpc->multithreading_enabled = 0;
        nfs_destroy_context(nfs);

        pid = server;
        server = 0;
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        printf("PASS: %s\n", sc.name);
}
#endif /* HAVE_MULTITHREADING */

int main(void)
{
        static const struct scenario scenarios[] = {
                {"refused export first", {MNT3ERR_ACCES, MNT3_OK}, "/c", NULL},
                {"refused export last", {MNT3_OK, MNT3ERR_NOENT}, "/b", NULL},
                {"empty file handle", {NO_HANDLE, MNT3ERR_ACCES}, NULL,
                 "Server returned an empty filehandle."},
                {"rejected call", {NO_PROGRAM, MNT3ERR_ACCES}, NULL,
                 "Server responded: Program not available"},
        };
        size_t i;

        alarm(60);
        atexit(stop_server);
        for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
                run(&scenarios[i]);
        }
        run_remount();
#ifdef HAVE_MULTITHREADING
        run_umount_mt();
#endif
        return 0;
}
#endif /* WIN32 */
