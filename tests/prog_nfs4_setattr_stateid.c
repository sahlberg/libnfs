/* SPDX-License-Identifier: GPL-3.0-or-later */
/* lchmod, lchown and lutimes must send the anonymous stateid in SETATTR. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include <arpa/inet.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-private.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL: %s:%d: %s\n", \
        __FILE__, __LINE__, #x); exit(1); } } while (0)

static void io_exact(int fd, void *buffer, size_t size)
{
        char *p = buffer;
        while (size) {
                struct pollfd ready = {.fd = fd, .events = POLLIN};
                CHECK(poll(&ready, 1, 2000) == 1);
                ssize_t n = read(fd, p, size);
                CHECK(n > 0);
                p += n;
                size -= (size_t)n;
        }
}

static void ignore(int err, struct nfs_context *nfs, void *data, void *priv)
{
        (void)err; (void)nfs; (void)data; (void)priv;
}

/* Called through a volatile pointer so the optimizer keeps the poisoning. */
static void *(*volatile fill)(void *, int, size_t) = memset;

/* Leave freed chunks of every plausible op-array size full of 0xa5. */
static void poison_heap(void)
{
        int n;
        for (n = 1; n <= 16; n++) {
                size_t size = sizeof(nfs_argop4) * n;
                void *p = malloc(size);
                CHECK(p != NULL);
                fill(p, 0xa5, size);
                free(p);
        }
}

/* Reads one COMPOUND from the peer and returns its SETATTR stateid. */
static stateid4 sent_setattr_stateid(struct rpc_context *rpc, int peer)
{
        static uint32_t wire[16384];
        uint32_t marker, size, i;
        ZDR decoder;
        struct rpc_msg call = {0};
        COMPOUND4args args = {0};
        stateid4 stateid = {0};
        int found = 0;

        CHECK(rpc_service(rpc, POLLOUT) == 0);
        io_exact(peer, &marker, 4);
        size = ntohl(marker) & 0x7fffffffu;
        CHECK(size <= sizeof(wire));
        io_exact(peer, wire, size);
        zdrmem_create(&decoder, (char *)wire, size, ZDR_DECODE);
        CHECK(zdr_callmsg(rpc, &decoder, &call));
        CHECK(zdr_COMPOUND4args(&decoder, &args));
        for (i = 0; i < args.argarray.argarray_len; i++) {
                nfs_argop4 *op = &args.argarray.argarray_val[i];
                if (op->argop == OP_SETATTR) {
                        stateid = op->nfs_argop4_u.opsetattr.stateid;
                        found = 1;
                }
        }
        zdr_destroy(&decoder);
        CHECK(found);
        return stateid;
}

static int failed;

static void check_anonymous(const char *what, stateid4 s)
{
        static const char zero[12];
        int i;

        if (s.seqid == 0 && !memcmp(s.other, zero, sizeof(zero))) {
                printf("ok   %s\n", what);
                return;
        }
        printf("FAIL %s: stateid %08x:", what, s.seqid);
        for (i = 0; i < 12; i++) {
                printf("%02x", (unsigned char)s.other[i]);
        }
        printf("\n");
        failed = 1;
}

int main(void)
{
        struct nfs_context *nfs = nfs_init_context();
        struct rpc_context *rpc;
        struct timeval times[2] = {{1, 0}, {2, 0}};
        int pair[2];

        CHECK(nfs != NULL);
        rpc = nfs_get_rpc_context(nfs);
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
        rpc_set_fd(rpc, pair[0]);
        rpc->is_connected = 1;
        rpc->program = NFS4_PROGRAM;
        rpc->version = NFS_V4;
        nfs->nfsi->version = NFS_V4;

        poison_heap();
        CHECK(nfs_lchmod_async(nfs, "/dir/file", 0755, ignore, NULL) == 0);
        check_anonymous("lchmod", sent_setattr_stateid(rpc, pair[1]));

        poison_heap();
        CHECK(nfs_lchown_async(nfs, "/dir/file", 1000, 1000,
                               ignore, NULL) == 0);
        check_anonymous("lchown", sent_setattr_stateid(rpc, pair[1]));

        poison_heap();
        CHECK(nfs_lutimes_async(nfs, "/dir/file", times, ignore, NULL) == 0);
        check_anonymous("lutimes", sent_setattr_stateid(rpc, pair[1]));

        nfs_destroy_context(nfs);
        close(pair[1]);
        return failed;
}
