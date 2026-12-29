/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The state an NFSv4.0 file handle carries from one lock call to the next. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#ifdef WIN32
int main(void) { return 77; }
#else
#include <arpa/inet.h>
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

static int peer, calls, last_status;
static nfsstat4 answer;         /* what the server says to the next request */
static uint32_t lock_stateid;   /* seqid of the lock stateid it gave out */
static uint32_t open_seqid;     /* the next one it takes from the open owner */
static uint32_t lock_owner;     /* the last one it was told */
static int new_owners;

static void note_owner(const lock_owner4 *owner)
{
        CHECK(owner->owner.owner_len == sizeof(lock_owner));
        memcpy(&lock_owner, owner->owner.owner_val, sizeof(lock_owner));
}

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

static nfsstat4 run_lock(const LOCK4args *arg, LOCK4res *res)
{
        if (arg->locker.new_lock_owner) {
                new_owners++;
                note_owner(&arg->locker.locker4_u.open_owner.lock_owner);
                CHECK(arg->locker.locker4_u.open_owner.open_seqid == open_seqid);
                /* RFC 7530 9.1.7: this error does not use up the seqid */
                if (answer != NFS4ERR_BAD_STATEID) {
                        open_seqid++;
                }
        } else {
                CHECK(arg->locker.locker4_u.lock_owner.lock_stateid.seqid ==
                      lock_stateid);
        }
        res->status = answer;
        if (answer == NFS4_OK) {
                res->LOCK4res_u.resok4.lock_stateid.seqid = ++lock_stateid;
        } else if (answer == NFS4ERR_DENIED) {
                res->LOCK4res_u.denied.owner.owner.owner_val = "other";
                res->LOCK4res_u.denied.owner.owner.owner_len = 5;
        }
        return answer;
}

static nfsstat4 run_unlock(const LOCKU4args *arg, LOCKU4res *res)
{
        CHECK(arg->lock_stateid.seqid == lock_stateid);
        res->LOCKU4res_u.lock_stateid.seqid = ++lock_stateid;
        return NFS4_OK;
}

static void serve(struct rpc_context *rpc)
{
        static uint32_t request[1024], reply[1024];
        struct rpc_msg call, msg;
        COMPOUND4args args;
        COMPOUND4res res;
        nfs_resop4 ops[4];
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
                case OP_LOCK:
                        res.status = run_lock(&arg->nfs_argop4_u.oplock,
                                              &ops[i].nfs_resop4_u.oplock);
                        break;
                case OP_LOCKU:
                        res.status = run_unlock(&arg->nfs_argop4_u.oplocku,
                                                &ops[i].nfs_resop4_u.oplocku);
                        break;
                case OP_LOCKT:
                        note_owner(&arg->nfs_argop4_u.oplockt.owner);
                        break;
                case OP_CLOSE:
                        CHECK(arg->nfs_argop4_u.opclose.seqid == open_seqid);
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

static void done_cb(int status, struct nfs_context *nfs, void *data,
                    void *private_data)
{
        (void)nfs;
        (void)data;
        (void)private_data;
        calls++;
        last_status = status;
}

static int finish(struct nfs_context *nfs)
{
        struct pollfd pfd[2];
        int i;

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
        calls = 0;
        return last_status;
}

static int do_fcntl(struct nfs_context *nfs, struct nfsfh *fh, int type)
{
        struct nfs4_flock fl;

        memset(&fl, 0, sizeof(fl));
        fl.l_type = type;
        fl.l_whence = SEEK_SET;
        fl.l_len = 1;
        CHECK(nfs_fcntl_async(nfs, fh, NFS4_F_SETLK, &fl, done_cb, NULL) == 0);
        return finish(nfs);
}

static int do_lockf(struct nfs_context *nfs, struct nfsfh *fh,
                    enum nfs4_lock_op cmd)
{
        CHECK(nfs_lockf_async(nfs, fh, cmd, 1, done_cb, NULL) == 0);
        return finish(nfs);
}

static struct nfs_context *start(struct nfsfh *fh)
{
        struct nfs_context *nfs = nfs_init_context();
        struct rpc_context *rpc;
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
        memset(fh, 0, sizeof(*fh));
        fh->fh.val = "file";
        fh->fh.len = 4;
        answer = NFS4_OK;
        lock_stateid = 0;
        open_seqid = fh->open_seqid = 1;
        return nfs;
}

static void end(struct nfs_context *nfs)
{
        nfs_destroy_context(nfs);
        close(peer);
}

/* LOCK and LOCKU both return a new stateid, which the next call has to use. */
static void test_stateid(void)
{
        struct nfsfh fh;
        struct nfs_context *nfs = start(&fh);
        int i;

        for (i = 0; i < 3; i++) {
                CHECK(do_fcntl(nfs, &fh, F_WRLCK) == 0);
                CHECK(do_fcntl(nfs, &fh, F_UNLCK) == 0);
                CHECK(do_lockf(nfs, &fh, NFS4_F_TLOCK) == 0);
                CHECK(do_lockf(nfs, &fh, NFS4_F_ULOCK) == 0);
        }
        CHECK(lock_stateid == 12);
        end(nfs);
        puts("PASS: lock stateid");
}

/*
 * The first LOCK uses up a seqid of the open owner, also when it is denied.
 * Sent with an old one, the next LOCK or CLOSE only gets the old reply again.
 */
static void test_open_seqid(int use_lockf)
{
        struct nfsfh *fh = calloc(1, sizeof(*fh));
        struct nfs_context *nfs;
        static const nfsstat4 answers[] = {
                NFS4ERR_DENIED, NFS4ERR_BAD_STATEID, NFS4ERR_DENIED, NFS4_OK,
                NFS4_OK,
        };
        size_t i;

        CHECK(fh != NULL);
        nfs = start(fh);
        fh->fh.val = strdup("file");
        CHECK(fh->fh.val != NULL);
        for (i = 0; i < sizeof(answers) / sizeof(answers[0]); i++) {
                answer = answers[i];
                CHECK((use_lockf ? do_lockf(nfs, fh, NFS4_F_TLOCK) :
                       do_fcntl(nfs, fh, F_WRLCK)) ==
                      (answer ? nfsstat4_to_errno(answer) : 0));
        }
        CHECK(open_seqid == 4);
        CHECK(nfs_close_async(nfs, fh, done_cb, NULL) == 0);
        CHECK(finish(nfs) == 0);
        end(nfs);
        printf("PASS: open seqid, %s\n", use_lockf ? "lockf" : "fcntl");
}

/* Every file handle has to introduce a lock owner of its own. */
static void test_two_handles(void)
{
        struct nfsfh fh, fh2;
        struct nfs_context *nfs = start(&fh);

        fh2 = fh;
        fh.open_owner = 7;
        fh2.open_owner = 8;
        new_owners = 0;

        CHECK(do_lockf(nfs, &fh, NFS4_F_TLOCK) == 0);
        CHECK(new_owners == 1 && lock_owner == 7);
        open_seqid = 1;
        CHECK(do_fcntl(nfs, &fh2, F_WRLCK) == 0);
        CHECK(new_owners == 2 && lock_owner == 8);

        /* Both are known now */
        CHECK(do_fcntl(nfs, &fh2, F_WRLCK) == 0);
        lock_stateid = fh.lock_stateid.seqid;
        CHECK(do_fcntl(nfs, &fh, F_WRLCK) == 0);
        CHECK(new_owners == 2);

        /* A handle doesn't conflict with its own locks */
        CHECK(do_lockf(nfs, &fh, NFS4_F_TEST) == 0);
        CHECK(lock_owner == 7);
        CHECK(do_lockf(nfs, &fh2, NFS4_F_TEST) == 0);
        CHECK(lock_owner == 8);
        end(nfs);
        puts("PASS: two file handles");
}

int main(void)
{
        test_stateid();
        test_open_seqid(0);
        test_open_seqid(1);
        test_two_handles();
        return 0;
}
#endif
