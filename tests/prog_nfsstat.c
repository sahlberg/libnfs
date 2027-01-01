/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * nfs_get_nfsstat() returns the status that the server failed an operation
 * with, and 0 for a failure that has none, also right after one that did. Runs
 * against a forked server on TCP loopback that gives scripted answers.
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

/* An answer is a status or one of these */
#define OK 0                 /* success, but ACCESS grants nothing */
#define REJECT (-1)          /* the call is rejected with PROC_UNAVAIL */
#define NO_REPLY (-2)
#define IN_RESULT 0x1000000  /* the COMPOUND is NFS4_OK, its operation is not */

struct scenario {
        const char *name;
        int version;
        int (*operation)(struct nfs_context *nfs);
        int answers[3];      /* to each call, in order */
        int ret;
        int nfsstat;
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

/* Every result starts with its status. */
union result3 {
        nfsstat3 status;
        mountres3 mnt;
        LOOKUP3res lookup;
        ACCESS3res access;
        CREATE3res create;
        GETATTR3res getattr;
        READDIRPLUS3res readdirplus;
        WRITE3res write;
};

static zdrproc_t answer_v3(uint32_t prog, uint32_t proc, int answer,
                           union result3 *res)
{
        LOOKUP3resok *lookup = &res->lookup.LOOKUP3res_u.resok;

        memset(res, 0, sizeof(*res));
        res->status = answer;
        if (prog == MOUNT_PROGRAM) {
                CHECK(proc == MOUNT3_MNT, "unexpected MOUNT call %u", proc);
                return (zdrproc_t)zdr_mountres3;
        }
        switch (proc) {
        case NFS3_GETATTR:
                res->getattr.GETATTR3res_u.resok.obj_attributes.type = NF3DIR;
                return (zdrproc_t)zdr_GETATTR3res;
        case NFS3_LOOKUP:
                if (answer == OK) {
                        lookup->object.data.data_len = 1;
                        lookup->object.data.data_val = "f";
                        lookup->obj_attributes.attributes_follow = 1;
                        lookup->obj_attributes.post_op_attr_u.attributes.type =
                                NF3REG;
                }
                return (zdrproc_t)zdr_LOOKUP3res;
        case NFS3_ACCESS:
                return (zdrproc_t)zdr_ACCESS3res;
        case NFS3_CREATE:
                return (zdrproc_t)zdr_CREATE3res;
        case NFS3_READDIRPLUS:
                return (zdrproc_t)zdr_READDIRPLUS3res;
        case NFS3_WRITE:
                return (zdrproc_t)zdr_WRITE3res;
        default:
                CHECK(0, "unexpected NFSv3 call %u", proc);
        }
        return NULL;
}

/* The operation of a COMPOUND that gets the scripted error */
static int gets_error(int op)
{
        return op == OP_SETCLIENTID || op == OP_LOOKUP || op == OP_OPEN;
}

static void answer_v4(COMPOUND4args *args, int answer, COMPOUND4res *res,
                      nfs_resop4 *results)
{
        int status = answer & ~IN_RESULT;
        u_int i;

        memset(res, 0, sizeof(*res));
        memset(results, 0, args->argarray.argarray_len * sizeof(*results));
        res->status = answer & IN_RESULT ? NFS4_OK : status;
        res->resarray.resarray_val = results;
        for (i = 0; i < args->argarray.argarray_len; i++) {
                nfs_argop4 *arg = &args->argarray.argarray_val[i];
                GETFH4resok *getfh = &results[i].nfs_resop4_u.opgetfh.
                                      GETFH4res_u.resok4;
                ACCESS4resok *access = &results[i].nfs_resop4_u.opaccess.
                                        ACCESS4res_u.resok4;

                res->resarray.resarray_len = i + 1;
                results[i].resop = arg->argop;
                if (status != NFS4_OK && gets_error(arg->argop)) {
                        results[i].nfs_resop4_u.opaccess.status = status;
                        break;
                }
                if (arg->argop == OP_GETFH) {
                        getfh->object.nfs_fh4_len = 1;
                        getfh->object.nfs_fh4_val = "f";
                } else if (arg->argop == OP_ACCESS) {
                        access->supported = arg->nfs_argop4_u.opaccess.access;
                }
        }
}

static int serve_one(struct rpc_context *rpc, int fd, const int *answers,
                     int *calls)
{
        static char request[4096], wire[4096];
        struct rpc_msg call, reply;
        struct accepted_reply *accepted = &reply.body.rbody.reply.areply;
        nfs_resop4 results[16];
        union result3 res3;
        COMPOUND4args args4;
        COMPOUND4res res4;
        uint32_t marker, size;
        int answer;
        ZDR in, out;

        if (transfer(fd, &marker, 4, 0)) {
                return -1;
        }
        size = ntohl(marker) & 0x7fffffffu;
        CHECK(size <= sizeof(request), "oversized RPC request");
        CHECK(transfer(fd, request, size, 0) == 0, "read RPC call");
        memset(&call, 0, sizeof(call));
        zdrmem_create(&in, request, size, ZDR_DECODE);
        CHECK(zdr_callmsg(rpc, &in, &call), "decode RPC call");

        memset(&reply, 0, sizeof(reply));
        reply.xid = call.xid;
        reply.direction = REPLY;
        reply.body.rbody.stat = MSG_ACCEPTED;
        accepted->stat = SUCCESS;
        accepted->reply_data.results.proc = (zdrproc_t)zdr_void;
        if (call.body.cbody.proc != 0) {
                CHECK(*calls < 3, "more calls than answers");
                answer = answers[(*calls)++];
                if (answer == NO_REPLY) {
                        zdr_destroy(&in);
                        return 0;
                }
                if (answer == REJECT) {
                        accepted->stat = PROC_UNAVAIL;
                } else if (call.body.cbody.prog == NFS4_PROGRAM &&
                           call.body.cbody.vers == NFS_V4) {
                        memset(&args4, 0, sizeof(args4));
                        CHECK(zdr_COMPOUND4args(&in, &args4), "decode COMPOUND");
                        CHECK(args4.argarray.argarray_len <= 16, "long COMPOUND");
                        answer_v4(&args4, answer, &res4, results);
                        accepted->reply_data.results.where =
                                (char *)&res4;
                        accepted->reply_data.results.proc =
                                (zdrproc_t)zdr_COMPOUND4res;
                } else {
                        accepted->reply_data.results.proc =
                                answer_v3(call.body.cbody.prog,
                                          call.body.cbody.proc, answer, &res3);
                        accepted->reply_data.results.where =
                                (char *)&res3;
                }
        }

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

static void serve(int listener, const int *answers)
{
        struct rpc_context *rpc = rpc_init_context();
        int calls = 0;

        CHECK(rpc != NULL, "create RPC context");
        for (;;) {
                int fd = accept(listener, NULL, NULL);

                if (fd < 0 && errno == EINTR) {
                        continue;
                }
                CHECK(fd >= 0, "accept: %s", strerror(errno));
                while (serve_one(rpc, fd, answers, &calls) == 0) {
                        ;
                }
                close(fd);
        }
}

static pid_t server;
static struct sockaddr_in server_addr;

static void start_server(const int *answers)
{
        socklen_t len = sizeof(server_addr);
        int listener = socket(AF_INET, SOCK_STREAM, 0);

        CHECK(listener >= 0, "socket: %s", strerror(errno));
        memset(&server_addr, 0, sizeof(server_addr));
        server_addr.sin_family = AF_INET;
        server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(listener, (struct sockaddr *)&server_addr, len) == 0,
              "bind: %s", strerror(errno));
        CHECK(listen(listener, 16) == 0, "listen: %s", strerror(errno));
        CHECK(getsockname(listener, (struct sockaddr *)&server_addr, &len) == 0,
              "getsockname: %s", strerror(errno));

        fflush(stdout);
        server = fork();
        CHECK(server >= 0, "fork: %s", strerror(errno));
        if (server == 0) {
                alarm(60);
                serve(listener, answers);
        }
        close(listener);
}

/* Also when a CHECK fails. It is 0 in the server. */
static void stop_server(void)
{
        pid_t pid = server;

        if (pid > 0) {
                server = 0;
                kill(pid, SIGKILL);
                waitpid(pid, NULL, 0);
        }
}

static struct nfs_context *new_context(int version)
{
        struct nfs_context *nfs = nfs_init_context();

        CHECK(nfs != NULL, "create NFS context");
        CHECK(version == 0 || nfs_set_version(nfs, version) == 0, "%s",
              nfs_get_error(nfs));
        nfs_set_autoreconnect(nfs, 0);
        nfs->nfsi->rootfh.len = 1;
        nfs->nfsi->rootfh.val = strdup("r");
        CHECK(nfs->nfsi->rootfh.val != NULL, "out of memory");
        return nfs;
}

/* A context with a connection to the server, without the calls of a mount */
static struct nfs_context *connected_context(int version)
{
        struct nfs_context *nfs = new_context(version);
        int fd = socket(AF_INET, SOCK_STREAM, 0);

        CHECK(fd >= 0, "socket: %s", strerror(errno));
        CHECK(connect(fd, (struct sockaddr *)&server_addr,
                      sizeof(server_addr)) == 0, "connect: %s", strerror(errno));
        CHECK(fcntl(fd, F_SETFL, O_NONBLOCK) == 0, "%s", strerror(errno));
        rpc_set_fd(nfs_get_rpc_context(nfs), fd);
        nfs_get_rpc_context(nfs)->is_connected = 1;
        return nfs;
}

static int do_mount(struct nfs_context *nfs)
{
        int port = ntohs(server_addr.sin_port);

        nfs_set_mountport(nfs, port);
        nfs_set_nfsport(nfs, port);
        return nfs_mount(nfs, "127.0.0.1", "/export");
}

static int do_stat(struct nfs_context *nfs)
{
        struct nfs_stat_64 st;

        return nfs_stat64(nfs, "/x", &st);
}

static int do_stat_twice(struct nfs_context *nfs)
{
        do_stat(nfs);
        return do_stat(nfs);
}

static int do_stat_and_fstat(struct nfs_context *nfs)
{
        struct nfs_stat_64 st;
        struct nfsfh fh;

        memset(&fh, 0, sizeof(fh));
        fh.fh.len = 1;
        fh.fh.val = "f";
        do_stat(nfs);
        return nfs_fstat64(nfs, &fh, &st);
}

static int do_access(struct nfs_context *nfs)
{
        return nfs_access(nfs, "/x", R_OK);
}

static int do_open(struct nfs_context *nfs)
{
        struct nfsfh *fh;

        return nfs_open(nfs, "/x", O_RDONLY, &fh);
}

static int do_open_nofollow(struct nfs_context *nfs)
{
        struct nfsfh *fh;

        return nfs_open(nfs, "/x", O_RDONLY | O_NOFOLLOW, &fh);
}

static int do_create(struct nfs_context *nfs)
{
        struct nfsfh *fh;

        return nfs_open2(nfs, "/x", O_RDWR | O_CREAT, 0644, &fh);
}

static int do_opendir(struct nfs_context *nfs)
{
        struct nfsdir *dir;

        return nfs_opendir(nfs, "/", &dir);
}

static int do_pwrite(struct nfs_context *nfs)
{
        struct nfsfh fh;

        memset(&fh, 0, sizeof(fh));
        fh.fh.len = 1;
        fh.fh.val = "f";
        return nfs_pwrite(nfs, &fh, "x", 1, 0);
}

static const struct scenario scenarios[] = {
        {"NFSv3 mount refused", NFS_V3, do_mount,
         {MNT3ERR_ACCES}, -EACCES, MNT3ERR_ACCES},
        {"mount refused over NFSv3 and then over NFSv4", 0, do_mount,
         {MNT3ERR_ACCES, NFS4ERR_RESOURCE}, -EIO, NFS4ERR_RESOURCE},
        {"NFSv3 lookup fails", NFS_V3, do_stat,
         {NFS3ERR_STALE}, -ESTALE, NFS3ERR_STALE},
        {"NFSv3 open fails", NFS_V3, do_open,
         {NFS3ERR_STALE}, -ESTALE, NFS3ERR_STALE},
        {"NFSv3 open without permission", NFS_V3, do_open,
         {OK, OK}, -EACCES, NFS3ERR_ACCES},
        {"NFSv3 access without permission", NFS_V3, do_access,
         {OK, OK}, -EACCES, NFS3ERR_ACCES},
        {"NFSv3 create refused", NFS_V3, do_create,
         {NFS3ERR_NOENT, OK, NFS3ERR_ACCES}, -EACCES, NFS3ERR_ACCES},
        {"NFSv3 create rejected", NFS_V3, do_create,
         {NFS3ERR_NOENT, OK, REJECT}, -EFAULT, 0},
        {"NFSv3 bad cookie", NFS_V3, do_opendir,
         {NFS3ERR_BAD_COOKIE}, -EIO, NFS3ERR_BAD_COOKIE},
        {"NFSv3 server fault", NFS_V3, do_opendir,
         {NFS3ERR_SERVERFAULT}, -EIO, NFS3ERR_SERVERFAULT},
        {"NFSv3 READDIR rejected", NFS_V3, do_opendir,
         {NFS3ERR_NOTSUPP, REJECT}, -EFAULT, 0},
        {"NFSv3 write fails", NFS_V3, do_pwrite,
         {NFS3ERR_NOSPC}, -ENOSPC, NFS3ERR_NOSPC},
        {"NFSv4 mount refused", NFS_V4, do_mount,
         {NFS4ERR_RESOURCE}, -EIO, NFS4ERR_RESOURCE},
        {"NFSv4 operation fails in a COMPOUND that is OK", NFS_V4, do_mount,
         {NFS4ERR_RESOURCE | IN_RESULT}, -EIO, NFS4ERR_RESOURCE},
        {"NFSv4 grace period", NFS_V4, do_stat,
         {NFS4ERR_GRACE}, -EIO, NFS4ERR_GRACE},
        {"NFSv4 parent is not a directory", NFS_V4, do_stat,
         {NFS4ERR_NOTDIR}, -ENOTDIR, NFS4ERR_NOTDIR},
        {"NFSv4 stat after the client state is lost", NFS_V4, do_stat_twice,
         {NFS4ERR_EXPIRED}, -EIO, NFS4ERR_EXPIRED},
        {"NFSv4 fstat after the client state is lost", NFS_V4,
         do_stat_and_fstat, {NFS4ERR_EXPIRED}, -EIO, NFS4ERR_EXPIRED},
        {"NFSv4 open without permission", NFS_V4, do_open,
         {OK}, -EACCES, NFS4ERR_ACCESS},
        {"NFSv4 access without permission", NFS_V4, do_access,
         {OK}, -EACCES, NFS4ERR_ACCESS},
        {"NFSv4 open of a symlink with O_NOFOLLOW", NFS_V4, do_open_nofollow,
         {NFS4ERR_SYMLINK}, -ELOOP, NFS4ERR_SYMLINK},
};

static void run(const struct scenario *sc, int service_thread)
{
        struct nfs_context *nfs;
        int ret;

        start_server(sc->answers);
        nfs = sc->operation == do_mount ? new_context(sc->version) :
                                          connected_context(sc->version);
#ifdef HAVE_MULTITHREADING
        if (service_thread) {
                CHECK(nfs_mt_service_thread_start(nfs) == 0, "%s",
                      nfs_get_error(nfs));
        }
#endif
        ret = sc->operation(nfs);
        CHECK(ret == sc->ret && nfs_get_nfsstat(nfs) == sc->nfsstat &&
              *nfs_get_error(nfs) != 0,
              "%s%s: returned %d with status %d, not %d with %d (%s)",
              sc->name, service_thread ? ", service thread" : "", ret,
              nfs_get_nfsstat(nfs), sc->ret, sc->nfsstat, nfs_get_error(nfs));
#ifdef HAVE_MULTITHREADING
        if (service_thread) {
                nfs_mt_service_thread_stop(nfs);
        }
#endif
        nfs_destroy_context(nfs);
        stop_server();
        printf("PASS: %s%s\n", sc->name,
               service_thread ? ", service thread" : "");
}

struct outcome {
        int calls;
        int ret;
        int nfsstat;
        char error[64];
};

static void outcome_cb(int ret, struct nfs_context *nfs, void *data,
                       void *private_data)
{
        struct outcome *outcome = private_data;

        (void)data;
        outcome->calls++;
        outcome->ret = ret;
        outcome->nfsstat = nfs_get_nfsstat(nfs);
        snprintf(outcome->error, sizeof(outcome->error), "%s",
                 nfs_get_error(nfs));
}

typedef int (*start_fn)(struct nfs_context *nfs, struct nfsfh *fh, nfs_cb cb,
                        void *private_data);

static int start_unlink(struct nfs_context *nfs, struct nfsfh *fh, nfs_cb cb,
                        void *private_data)
{
        (void)fh;
        nfs_set_readonly(nfs, 1);
        return nfs_unlink_async(nfs, "/x", cb, private_data);
}

static int start_lseek(struct nfs_context *nfs, struct nfsfh *fh, nfs_cb cb,
                       void *private_data)
{
        return nfs_lseek_async(nfs, fh, -1, SEEK_SET, cb, private_data);
}

static int start_stat(struct nfs_context *nfs, struct nfsfh *fh, nfs_cb cb,
                      void *private_data)
{
        (void)fh;
        return nfs_stat64_async(nfs, "/b", cb, private_data);
}

static int start_pwrite(struct nfs_context *nfs, struct nfsfh *fh, nfs_cb cb,
                        void *private_data)
{
        return nfs_pwrite_async(nfs, fh, "x", 1, 0, cb, private_data);
}

static int start_ftruncate(struct nfs_context *nfs, struct nfsfh *fh, nfs_cb cb,
                           void *private_data)
{
        return nfs_ftruncate_async(nfs, fh, 0, cb, private_data);
}

static int start_fchmod(struct nfs_context *nfs, struct nfsfh *fh, nfs_cb cb,
                        void *private_data)
{
        return nfs_fchmod_async(nfs, fh, 0644, cb, private_data);
}

static int start_fchown(struct nfs_context *nfs, struct nfsfh *fh, nfs_cb cb,
                        void *private_data)
{
        return nfs_fchown_async(nfs, fh, 0, 0, cb, private_data);
}

static int start_sync_pwrite(struct nfs_context *nfs, struct nfsfh *fh,
                             nfs_cb cb, void *private_data)
{
        cb(nfs_pwrite(nfs, fh, "x", 1, 0), nfs, NULL, private_data);
        return 0;
}

/*
 * Of two operations in flight, the second must not get the first one's. One
 * without a reply is cancelled when the context is destroyed.
 */
static void run_two_in_flight(const char *second_name, int version,
                              start_fn start, int answer, int ret)
{
        const int answers[3] = {NFS3ERR_STALE, answer};
        struct outcome first = {0, 0, 0}, second = {0, 0, 0};
        struct nfs_context *nfs;
        struct nfsfh fh;
        int i;

        memset(&fh, 0, sizeof(fh));
        fh.fh.len = 1;
        fh.fh.val = "f";
        start_server(answers);
        nfs = connected_context(version);
        CHECK(nfs_stat64_async(nfs, "/a", outcome_cb, &first) == 0, "%s",
              nfs_get_error(nfs));
        CHECK(start(nfs, &fh, outcome_cb, &second) == 0, "%s",
              nfs_get_error(nfs));
        for (i = 0; i < 100 && !(first.calls &&
                                 (second.calls || answer == NO_REPLY)); i++) {
                struct pollfd pfd = {nfs_get_fd(nfs), nfs_which_events(nfs), 0};

                CHECK(poll(&pfd, 1, 2000) > 0, "no reply");
                CHECK(nfs_service(nfs, pfd.revents) == 0, "%s",
                      nfs_get_error(nfs));
        }
        nfs_destroy_context(nfs);
        CHECK(first.ret == -ESTALE && first.nfsstat == NFS3ERR_STALE,
              "%s: the first returned %d with status %d", second_name,
              first.ret, first.nfsstat);
        CHECK(second.calls == 1 && second.ret == ret && second.nfsstat == 0,
              "%s: %d callbacks, the second returned %d with status %d",
              second_name, second.calls, second.ret, second.nfsstat);
        CHECK(ret != -EINTR || !strcmp(second.error, "Command was cancelled"),
              "%s: the error is \"%s\"", second_name, second.error);
        stop_server();
        printf("PASS: two in flight, %s\n", second_name);
}

/* The error says so when a call times out. */
static void run_timeouts(int version)
{
        static const int answers[3] = {NO_REPLY, NO_REPLY, NO_REPLY};
        static const start_fn start[3] = {start_stat, nfs_fstat64_async,
                                          start_pwrite};
        struct outcome outcome[3];
        struct nfs_context *nfs;
        struct nfsfh fh;
        int i;

        memset(outcome, 0, sizeof(outcome));
        memset(&fh, 0, sizeof(fh));
        fh.fh.len = 1;
        fh.fh.val = "f";
        start_server(answers);
        nfs = connected_context(version);
        rpc_set_resiliency(nfs_get_rpc_context(nfs), 0, 1000, 0);
        for (i = 0; i < 3; i++) {
                CHECK(start[i](nfs, &fh, outcome_cb, &outcome[i]) == 0, "%s",
                      nfs_get_error(nfs));
        }
        while (!outcome[0].calls || !outcome[1].calls || !outcome[2].calls) {
                struct pollfd pfd = {nfs_get_fd(nfs), nfs_which_events(nfs), 0};

                CHECK(poll(&pfd, 1, 100) >= 0, "poll: %s", strerror(errno));
                CHECK(nfs_service(nfs, pfd.revents) == 0, "%s",
                      nfs_get_error(nfs));
        }
        for (i = 0; i < 3; i++) {
                CHECK(outcome[i].ret == -EINTR && outcome[i].nfsstat == 0 &&
                      !strcmp(outcome[i].error, "Command timed out"),
                      "NFSv%d timeout %d: returned %d with status %d (%s)",
                      version, i, outcome[i].ret, outcome[i].nfsstat,
                      outcome[i].error);
        }
        nfs_destroy_context(nfs);
        stop_server();
        printf("PASS: NFSv%d timeouts\n", version);
}

/* An operation that fails on its own must not get the status of the last one. */
static void run_local_failures(void)
{
        static const struct {
                const char *name;
                int version;
                start_fn start;
                int ret;
        } failures[] = {
                {"unlink on a read-only context", NFS_V3, start_unlink, -EROFS},
                {"NFSv3 seek to before the file", NFS_V3, start_lseek, -EINVAL},
                {"NFSv4 seek to before the file", NFS_V4, start_lseek, -EINVAL},
                {"NFSv3 lookup that can't be sent", NFS_V3, start_stat, -ENOMEM},
                {"NFSv3 fstat that can't be sent", NFS_V3, nfs_fstat_async,
                 -ENOMEM},
                {"NFSv3 fstat64 that can't be sent", NFS_V3, nfs_fstat64_async,
                 -ENOMEM},
                {"NFSv3 getacl that can't be sent", NFS_V3, nfs3_getacl_async,
                 -ENOMEM},
                {"NFSv3 ftruncate that can't be sent", NFS_V3, start_ftruncate,
                 -ENOMEM},
                {"NFSv3 fchmod that can't be sent", NFS_V3, start_fchmod,
                 -ENOMEM},
                {"NFSv3 fchown that can't be sent", NFS_V3, start_fchown,
                 -ENOMEM},
                {"sync NFSv3 pwrite that can't be sent", NFS_V3,
                 start_sync_pwrite, -1},
        };
        char long_handle[NFS3_FHSIZE + 1];
        size_t i;

        memset(long_handle, 'f', sizeof(long_handle));
        for (i = 0; i < sizeof(failures) / sizeof(failures[0]); i++) {
                struct nfs_context *nfs = new_context(failures[i].version);
                struct outcome outcome = {0, 0, 0};
                struct nfsfh fh;

                /* Too long to encode */
                memset(&fh, 0, sizeof(fh));
                fh.fh.len = sizeof(long_handle);
                fh.fh.val = long_handle;
                free(nfs->nfsi->rootfh.val);
                nfs->nfsi->rootfh.val = calloc(1, sizeof(long_handle));
                CHECK(nfs->nfsi->rootfh.val != NULL, "out of memory");
                nfs->nfsi->rootfh.len = sizeof(long_handle);
                nfs->nfsstat = NFS3ERR_STALE;
                failures[i].start(nfs, &fh, outcome_cb, &outcome);
                CHECK(outcome.calls == 1 && outcome.ret == failures[i].ret &&
                      outcome.nfsstat == 0,
                      "%s: %d callbacks, returned %d with status %d",
                      failures[i].name, outcome.calls, outcome.ret,
                      outcome.nfsstat);
                nfs_destroy_context(nfs);
                printf("PASS: %s\n", failures[i].name);
        }
}

int main(void)
{
        size_t i;

        alarm(60);
        atexit(stop_server);
        for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
                run(&scenarios[i], 0);
        }
#ifdef HAVE_MULTITHREADING
        for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
                /*
                 * A failed mount disconnects, which races with the service
                 * thread. After the client state is lost a call returns
                 * -EFAULT with a service thread, not -EIO.
                 */
                if (scenarios[i].operation != do_mount &&
                    scenarios[i].nfsstat != NFS4ERR_EXPIRED) {
                        run(&scenarios[i], 1);
                }
        }
#endif
        run_two_in_flight("NFSv3 stat rejected", NFS_V3, start_stat, REJECT,
                          -EFAULT);
        run_two_in_flight("NFSv3 pwrite rejected", NFS_V3, start_pwrite, REJECT,
                          -EFAULT);
        run_two_in_flight("NFSv4 stat cancelled", NFS_V4, start_stat, NO_REPLY,
                          -EINTR);
        run_two_in_flight("NFSv4 fstat cancelled", NFS_V4, nfs_fstat64_async,
                          NO_REPLY, -EINTR);
        run_timeouts(NFS_V3);
        run_timeouts(NFS_V4);
        run_local_failures();
        return 0;
}
#endif /* WIN32 */
