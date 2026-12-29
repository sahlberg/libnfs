/* SPDX-License-Identifier: GPL-3.0-or-later */
/* A server that answers NFS4ERR_NOTDIR where a symlink stands for a directory. */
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
#define MAX_OPS 64

/* All the server has, in its root. Every directory holds the same. */
static const struct object {
        const char *name;
        nfs_ftype4 type;
        const char *target;
} objects[] = {
        {"dir", NF4DIR, NULL},
        {"file", NF4REG, NULL},
        {"link", NF4LNK, "dir"},
        {"link2", NF4LNK, "link"},
        {"filelink", NF4LNK, "file"},
};
static const struct object root = {"/", NF4DIR, NULL};

struct fixture {
        struct nfs_context *nfs;
        int peer, requests, calls, status;
        /* NFS4ERR_NOTDIR, or NFS4ERR_SYMLINK as Linux answers for a symlink */
        nfsstat4 link_error;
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

static const struct object *find(const component4 *name)
{
        size_t i;

        for (i = 0; i < sizeof(objects) / sizeof(objects[0]); i++) {
                if (strlen(objects[i].name) == name->utf8string_len &&
                    !memcmp(objects[i].name, name->utf8string_val,
                            name->utf8string_len)) {
                        return &objects[i];
                }
        }
        return NULL;
}

static nfsstat4 needs_directory(struct fixture *f, const struct object *current)
{
        if (current->type == NF4DIR) return NFS4_OK;
        return current->type == NF4LNK ? f->link_error : NFS4ERR_NOTDIR;
}

static nfsstat4 run_op(struct fixture *f, nfs_resop4 *result,
                       const nfs_argop4 *arg, const struct object **current)
{
        static uint32_t mask[2] = {1u << FATTR4_TYPE, 1u << (FATTR4_MODE - 32)};
        static uint32_t values[2];
        nfsstat4 status = NFS4_OK;

        result->resop = arg->argop;
        switch (arg->argop) {
        case OP_PUTROOTFH:
                *current = &root;
                result->nfs_resop4_u.opputrootfh.status = status;
                break;
        case OP_LOOKUP: {
                const struct object *next = find(&arg->nfs_argop4_u.oplookup.objname);

                if ((*current)->type == NF4LNK) status = NFS4ERR_SYMLINK;
                else if ((*current)->type != NF4DIR) status = NFS4ERR_NOTDIR;
                else if (!next) status = NFS4ERR_NOENT;
                else *current = next;
                result->nfs_resop4_u.oplookup.status = status;
                break;
        }
        case OP_GETATTR: {
                GETATTR4resok *ok = &result->nfs_resop4_u.opgetattr.GETATTR4res_u.resok4;

                values[0] = htonl((*current)->type);
                values[1] = htonl(0755);
                ok->obj_attributes.attrmask.bitmap4_len = 2;
                ok->obj_attributes.attrmask.bitmap4_val = mask;
                ok->obj_attributes.attr_vals.attrlist4_len = sizeof(values);
                ok->obj_attributes.attr_vals.attrlist4_val = (char *)values;
                break;
        }
        case OP_GETFH:
                result->nfs_resop4_u.opgetfh.GETFH4res_u.resok4.object.nfs_fh4_val = "fh";
                result->nfs_resop4_u.opgetfh.GETFH4res_u.resok4.object.nfs_fh4_len = 2;
                break;
        case OP_READLINK: {
                READLINK4resok *ok = &result->nfs_resop4_u.opreadlink.READLINK4res_u.resok4;

                CHECK((*current)->target, "READLINK of %s", (*current)->name);
                ok->link.utf8string_val = (char *)(*current)->target;
                ok->link.utf8string_len = strlen((*current)->target);
                break;
        }
        case OP_READDIR:
                status = needs_directory(f, *current);
                result->nfs_resop4_u.opreaddir.status = status;
                result->nfs_resop4_u.opreaddir.READDIR4res_u.resok4.reply.eof = 1;
                break;
        case OP_OPEN:
                status = needs_directory(f, *current);
                result->nfs_resop4_u.opopen.status = status;
                result->nfs_resop4_u.opopen.OPEN4res_u.resok4.stateid.seqid = 1;
                result->nfs_resop4_u.opopen.OPEN4res_u.resok4.delegation.delegation_type = OPEN_DELEGATE_NONE;
                break;
        case OP_ACCESS:
                break;
        default: CHECK(0, "unsupported fixture op %u", arg->argop);
        }
        return status;
}

static void serve(struct fixture *f)
{
        static char request[8192], reply[8192];
        static nfs_resop4 ops[MAX_OPS];
        const struct object *current = &root;
        uint32_t marker, size, i;
        ZDR decoder, encoder;
        struct rpc_msg call = {0}, response = {0};
        COMPOUND4args args = {0};
        COMPOUND4res result = {0};

        read_exact(f->peer, &marker, sizeof(marker));
        marker = ntohl(marker);
        CHECK(marker & 0x80000000u, "fragmented request not expected");
        size = marker & 0x7fffffffu;
        CHECK(size <= sizeof(request), "oversized RPC request");
        read_exact(f->peer, request, size);
        zdrmem_create(&decoder, request, size, ZDR_DECODE);
        CHECK(zdr_callmsg(f->nfs->rpc, &decoder, &call), "decode RPC call");
        CHECK(zdr_COMPOUND4args(&decoder, &args), "decode NFS compound");
        CHECK(args.argarray.argarray_len <= MAX_OPS, "%u operations",
              args.argarray.argarray_len);
        CHECK(++f->requests <= 10, "unbounded retry");

        memset(ops, 0, sizeof(ops));
        result.resarray.resarray_val = ops;
        for (i = 0; i < args.argarray.argarray_len && result.status == NFS4_OK; i++) {
                result.status = run_op(f, &ops[i], &args.argarray.argarray_val[i], &current);
        }
        result.resarray.resarray_len = i;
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

static void opened_dir(int status, struct nfs_context *nfs, void *data, void *private_data)
{
        struct fixture *f = private_data;

        f->calls++;
        f->status = status;
        if (status == 0) nfs_closedir(nfs, data);
}

static void opened_file(int status, struct nfs_context *nfs, void *data, void *private_data)
{
        struct fixture *f = private_data;

        (void)nfs;
        f->calls++;
        f->status = status;
        if (status == 0) nfs_free_nfsfh(data);
}

static int finish(struct fixture *f)
{
        uint64_t start = rpc_current_time();

        f->calls = f->requests = 0;
        while (f->calls == 0) {
                struct pollfd fd[2] = {
                        {.fd = nfs_get_fd(f->nfs), .events = nfs_which_events(f->nfs)},
                        {.fd = f->peer, .events = POLLIN}
                };
                CHECK(rpc_current_time() - start < 15000, "deadline exceeded");
                CHECK(poll(fd, 2, 10) >= 0, "poll");
                CHECK(nfs_service(f->nfs, fd[0].revents) == 0, "nfs_service: %s",
                      nfs_get_error(f->nfs));
                if (fd[1].revents & POLLIN) serve(f);
        }
        CHECK(f->calls == 1, "callback called twice");
        return f->status;
}

static int list(struct fixture *f, const char *path)
{
        CHECK(nfs_opendir_async(f->nfs, path, opened_dir, f) == 0,
              "queue opendir: %s", nfs_get_error(f->nfs));
        return finish(f);
}

static int open_file(struct fixture *f, const char *path)
{
        CHECK(nfs_open_async(f->nfs, path, O_RDONLY, opened_file, f) == 0,
              "queue open: %s", nfs_get_error(f->nfs));
        return finish(f);
}

static void start(struct fixture *f, nfsstat4 link_error)
{
        struct timeval timeout = {.tv_sec = 2};
        struct rpc_context *rpc;
        int pair[2];

        memset(f, 0, sizeof(*f));
        f->link_error = link_error;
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
}

static void end(struct fixture *f)
{
        CHECK(rpc_queue_length(f->nfs->rpc) == 0, "request leak");
        nfs_destroy_context(f->nfs);
        close(f->peer);
}

int main(void)
{
        static const struct {
                const char *path;
                int file, status;
        } cases[] = {
                {"/dir", 0, 0},
                {"/link", 0, 0},
                {"/link2", 0, 0},
                {"/dir/link", 0, 0},
                {"/link/dir", 0, 0},
                {"/dir/file", 1, 0},
                {"/link/file", 1, 0},
                {"/link2/file", 1, 0},
                /* What really isn't a directory still fails */
                {"/file", 0, -ENOTDIR},
                {"/filelink", 0, -ENOTDIR},
                {"/file/file", 1, -ENOTDIR},
        };
        static const nfsstat4 link_errors[] = {NFS4ERR_SYMLINK, NFS4ERR_NOTDIR};
        struct fixture f;
        size_t i, j;

        for (i = 0; i < 2; i++) {
                start(&f, link_errors[i]);
                for (j = 0; j < sizeof(cases) / sizeof(cases[0]); j++) {
                        int status = cases[j].file ? open_file(&f, cases[j].path) :
                                list(&f, cases[j].path);

                        CHECK(status == cases[j].status,
                              "%s of %s, %s for a symlink: status %d, %s",
                              cases[j].file ? "open" : "opendir", cases[j].path,
                              nfsstat4_to_str(link_errors[i]), status,
                              nfs_get_error(f.nfs));
                }
                end(&f);
                printf("PASS: %s for a symlink\n", nfsstat4_to_str(link_errors[i]));
        }
        return 0;
}
