/* A record is put together from its fragments, however many there are. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#ifdef WIN32
int main(void) { return 77; }
#else
#include <arpa/inet.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-raw-mount.h"

#define CHECK(x) do { if (!(x)) { \
        fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); exit(1); \
} } while (0)

#define HEADER 40
#define PATH_LEN 1000
#define RECORD (HEADER + 4 + PATH_LEN)
#define MANY 1000000

static char record[RECORD + MANY];
static char wire[5 * (RECORD + MANY)];
static int calls;

static int mnt_cb(struct rpc_context *rpc, struct rpc_msg *call, void *opaque)
{
        const char *path = *(dirpath *)call->body.cbody.args;

        (void)opaque;
        CHECK(strlen(path) == PATH_LEN);
        CHECK(!memcmp(path, record + HEADER + 4, PATH_LEN));
        calls++;
        return rpc_send_reply(rpc, call, NULL, (zdrproc_t)zdr_void, 0);
}

/* The first fragment has to hold the xid, so it has at least 8 bytes. */
static void send_record(struct rpc_context *rpc, int peer, size_t size,
                        size_t fragment)
{
        size_t pos = 0, len = 0, sent = 0;
        ssize_t count;
        char buf[128];

        while (pos < size) {
                size_t n = pos || fragment > 8 ? fragment : 8;
                uint32_t marker;

                if (n > size - pos) {
                        n = size - pos;
                }
                marker = htonl(n | (pos + n == size ? 0x80000000u : 0));
                memcpy(wire + len, &marker, 4);
                memcpy(wire + len + 4, record + pos, n);
                len += n + 4;
                pos += n;
        }
        calls = 0;
        while (sent < len) {
                CHECK(calls == 0);
                count = send(peer, wire + sent, len - sent, MSG_DONTWAIT);
                CHECK(count > 0);
                sent += count;
                CHECK(rpc_service(rpc, POLLIN) == 0);
        }
        CHECK(calls == 1);
        CHECK(recv(peer, buf, sizeof(buf), MSG_DONTWAIT) > 0);
}

int main(void)
{
        static const uint32_t header[HEADER / 4 + 1] = {
                0x11223344, 0, 2,       /* xid, CALL, rpcvers */
                MOUNT_PROGRAM, MOUNT_V3, MOUNT3_MNT,
                0, 0, 0, 0,             /* AUTH_NONE cred and verf */
                PATH_LEN,
        };
        struct service_proc procs[] = {
                { MOUNT3_MNT, mnt_cb, (zdrproc_t)zdr_dirpath, sizeof(dirpath),
                  NULL },
        };
        struct rpc_context *rpc;
        uint32_t word;
        size_t i;
        int sv[2];

        for (i = 0; i < sizeof(header) / 4; i++) {
                word = htonl(header[i]);
                memcpy(record + 4 * i, &word, 4);
        }
        for (i = 0; i < PATH_LEN; i++) {
                record[HEADER + 4 + i] = 'a' + i % 23;
        }

        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        rpc = rpc_init_server_context(sv[0]);
        CHECK(rpc != NULL);
        CHECK(rpc_register_service(rpc, MOUNT_PROGRAM, MOUNT_V3, procs,
                                   1) == 0);

        for (i = 1; i <= RECORD; i++) {
                send_record(rpc, sv[1], RECORD, i);
        }
        /* This took minutes when every fragment had to walk a list. */
        alarm(60);
        send_record(rpc, sv[1], RECORD + MANY, 1);

        rpc_destroy_context(rpc);
        close(sv[1]);
        return 0;
}
#endif
