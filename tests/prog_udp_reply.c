/* UDP replies must complete their PDU once without leaving stale state. */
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

#define CHECK(x) do { if (!(x)) { \
        fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); exit(1); \
} } while (0)

static uint32_t get32(const unsigned char *p)
{
        uint32_t v;

        memcpy(&v, p, 4);
        return ntohl(v);
}

static unsigned char *put32(unsigned char *p, uint32_t v)
{
        v = htonl(v);
        memcpy(p, &v, 4);
        return p + 4;
}

static int make_server(uint16_t *port)
{
        struct sockaddr_in sin;
        socklen_t len = sizeof(sin);
        int fd;

        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK((fd = socket(AF_INET, SOCK_DGRAM, 0)) >= 0);
        CHECK(bind(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
        CHECK(getsockname(fd, (struct sockaddr *)&sin, &len) == 0);
        *port = ntohs(sin.sin_port);
        return fd;
}

static struct rpc_context *setup_rpc(uint16_t port, int broadcast, int hashes)
{
        struct rpc_context *rpc = rpc_init_udp_context();
        char addr[] = "127.0.0.1";

        CHECK(rpc != NULL);
        if (hashes) {
                CHECK(rpc_set_hash_size(rpc, hashes) == 0);
        }
        CHECK(rpc_bind_udp(rpc, addr, 0) == 0);
        CHECK(rpc_set_udp_destination(rpc, addr, port, broadcast) == 0);
        return rpc;
}

static uint32_t recv_request(int fd, struct sockaddr_in *from, socklen_t *fromlen)
{
        unsigned char req[4096];
        struct pollfd pfd;
        ssize_t n;

        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        CHECK(poll(&pfd, 1, 1000) == 1);
        *fromlen = sizeof(*from);
        n = recvfrom(fd, req, sizeof(req), 0,
                     (struct sockaddr *)from, fromlen);
        CHECK(n >= 4);
        return get32(req);
}

static void send_words(int fd, const struct sockaddr_in *to, socklen_t tolen,
                       uint32_t xid, const uint32_t *words, int nwords)
{
        unsigned char buf[256], *p = buf;
        ssize_t len = 4 + 4 * nwords;

        CHECK(len <= (ssize_t)sizeof(buf));
        p = put32(p, xid);
        for (int i = 0; i < nwords; i++) {
                p = put32(p, words[i]);
        }
        CHECK(sendto(fd, buf, (size_t)len, 0,
                     (const struct sockaddr *)to, tolen) == len);
}

static int null_calls[3], null_success[3], null_cancel[3], null_error[3];
static struct rpc_pdu *cb_cancel_pdu;
static int cb_cancel_ret;

static void null_cb(struct rpc_context *rpc, int status, void *data,
                    void *private_data)
{
        int idx = (int)(intptr_t)private_data;

        (void)data;
        CHECK(idx >= 1 && idx <= 2);
        null_calls[idx]++;
        if (status == RPC_STATUS_SUCCESS) {
                null_success[idx]++;
                if (cb_cancel_pdu) {
                        struct rpc_pdu *pdu = cb_cancel_pdu;

                        cb_cancel_pdu = NULL;
                        cb_cancel_ret = rpc_cancel_pdu(rpc, pdu);
                }
        } else if (status == RPC_STATUS_CANCEL) {
                null_cancel[idx]++;
        } else {
                null_error[idx]++;
        }
}

static void reset_null_counts(void)
{
        memset(null_calls, 0, sizeof(null_calls));
        memset(null_success, 0, sizeof(null_success));
        memset(null_cancel, 0, sizeof(null_cancel));
        memset(null_error, 0, sizeof(null_error));
        cb_cancel_pdu = NULL;
        cb_cancel_ret = -1;
}

static void test_unicast(void)
{
        static const uint32_t reply[] = { 1, 0, 0, 0, 0 };
        struct sockaddr_in from;
        socklen_t fromlen;
        struct rpc_context *rpc;
        uint16_t port;
        uint32_t xid;
        int server = make_server(&port);

        reset_null_counts();
        rpc = setup_rpc(port, 0, 0);
        CHECK(rpc_null_task(rpc, NFS_PROGRAM, NFS_V3, null_cb,
                            (void *)1) != NULL);

        xid = recv_request(server, &from, &fromlen);
        send_words(server, &from, fromlen, xid, reply,
                   (int)(sizeof(reply) / sizeof(reply[0])));
        CHECK(rpc_service(rpc, POLLIN) == 0);

        CHECK(null_calls[1] == 1 && null_success[1] == 1);
        CHECK(rpc->pdu == NULL);
        rpc_destroy_context(rpc);
        CHECK(null_calls[1] == 1 && null_cancel[1] == 0);
        close(server);
}

static void test_broadcast_chain(void)
{
        static const uint32_t reply[] = { 1, 0, 0, 0, 0 };
        struct sockaddr_in from1, from2;
        socklen_t fromlen1, fromlen2;
        struct rpc_context *rpc;
        uint16_t port;
        uint32_t xid1, xid2;
        int server = make_server(&port);

        reset_null_counts();
        /* Force both broadcast PDUs into the same waitpdu hash chain. */
        rpc = setup_rpc(port, 1, 1);
        CHECK(rpc_null_task(rpc, NFS_PROGRAM, NFS_V3, null_cb,
                            (void *)1) != NULL);
        CHECK(rpc_null_task(rpc, NFS_PROGRAM, NFS_V3, null_cb,
                            (void *)2) != NULL);

        xid1 = recv_request(server, &from1, &fromlen1);
        xid2 = recv_request(server, &from2, &fromlen2);
        CHECK(xid1 != xid2);

        /* Answer the first request; the second PDU must remain findable. */
        send_words(server, &from1, fromlen1, xid1, reply,
                   (int)(sizeof(reply) / sizeof(reply[0])));
        CHECK(rpc_service(rpc, POLLIN) == 0);
        CHECK(null_success[1] + null_success[2] == 1);
        CHECK(rpc->pdu == NULL);

        /* Answer the second request through the shared hash chain. */
        send_words(server, &from2, fromlen2, xid2, reply,
                   (int)(sizeof(reply) / sizeof(reply[0])));
        CHECK(rpc_service(rpc, POLLIN) == 0);
        CHECK(null_success[1] == 1 && null_success[2] == 1);
        CHECK(null_calls[1] + null_calls[2] == 2);
        CHECK(rpc->pdu == NULL);

        /* Destroy cancels the still queued broadcast PDUs once each. */
        rpc_destroy_context(rpc);
        CHECK(null_cancel[1] == 1 && null_cancel[2] == 1);
        CHECK(null_calls[1] + null_calls[2] == 4);
        close(server);
}

static void test_broadcast_cancel_in_callback(void)
{
        static const uint32_t reply[] = { 1, 0, 0, 0, 0 };
        struct sockaddr_in from1, from2;
        socklen_t fromlen1, fromlen2;
        struct rpc_context *rpc;
        struct rpc_pdu *p1, *p2;
        uint16_t port;
        uint32_t xid1, xid2;
        int server = make_server(&port);

        reset_null_counts();
        rpc = setup_rpc(port, 1, 1);
        p1 = rpc_null_task(rpc, NFS_PROGRAM, NFS_V3, null_cb, (void *)1);
        p2 = rpc_null_task(rpc, NFS_PROGRAM, NFS_V3, null_cb, (void *)2);
        CHECK(p1 != NULL && p2 != NULL);

        xid1 = recv_request(server, &from1, &fromlen1);
        xid2 = recv_request(server, &from2, &fromlen2);
        CHECK(xid1 != xid2);

        /* Cancelling the broadcast PDU from inside its own callback must
         * unlink it and clear the active pointer before it is freed. */
        cb_cancel_pdu = p1;
        send_words(server, &from1, fromlen1, xid1, reply,
                   (int)(sizeof(reply) / sizeof(reply[0])));
        CHECK(rpc_service(rpc, POLLIN) == 0);
        CHECK(cb_cancel_ret == 0);
        CHECK(null_success[1] == 1 && null_calls[1] == 1);
        CHECK(rpc->pdu == NULL);

        send_words(server, &from2, fromlen2, xid2, reply,
                   (int)(sizeof(reply) / sizeof(reply[0])));
        CHECK(rpc_service(rpc, POLLIN) == 0);
        CHECK(null_success[2] == 1 && null_calls[2] == 1);
        CHECK(rpc->pdu == NULL);

        rpc_destroy_context(rpc);
        CHECK(null_cancel[1] == 0 && null_cancel[2] == 1);
        CHECK(null_calls[1] == 1 && null_calls[2] == 2);
        close(server);
}

static int read_calls, read_status, read_res_status;
static uint32_t read_count, read_len;
static int read_eof;
static const char *read_error;
static unsigned char read_buf[32];

static void read_cb(struct rpc_context *rpc, int status, void *data,
                    void *private_data)
{
        const READ3res *res = data;

        (void)rpc;
        (void)private_data;
        read_calls++;
        read_status = status;
        if (status == RPC_STATUS_SUCCESS) {
                read_res_status = res->status;
                read_count = res->READ3res_u.resok.count;
                read_eof = res->READ3res_u.resok.eof;
                read_len = res->READ3res_u.resok.data.data_len;
        } else {
                read_error = data;
        }
}

static void reset_read(void)
{
        read_calls = 0;
        read_status = -1;
        read_res_status = -1;
        read_count = read_len = 0;
        read_eof = 0;
        read_error = NULL;
        memset(read_buf, 0, sizeof(read_buf));
}

static void test_zero_copy(int short_reply)
{
        static const char fh[] = "testfh00";
        static const char payload[] = "hello world!";
        struct sockaddr_in from;
        socklen_t fromlen;
        struct rpc_context *rpc;
        uint16_t port;
        uint32_t xid, count = short_reply ? 20 : 12;
        READ3args args;
        unsigned char reply[44 + sizeof(payload)];
        unsigned char *p = reply;
        int server = make_server(&port);

        reset_read();
        rpc = setup_rpc(port, 0, 0);
        memset(&args, 0, sizeof(args));
        args.file.data.data_len = sizeof(fh) - 1;
        args.file.data.data_val = (char *)fh;
        args.count = count;
        CHECK(rpc_nfs3_read_task(rpc, read_cb, read_buf, count, &args,
                                 NULL) != NULL);

        xid = recv_request(server, &from, &fromlen);
        p = put32(p, xid);
        p = put32(p, 1);          /* REPLY */
        p = put32(p, 0);          /* MSG_ACCEPTED */
        p = put32(p, 0);          /* AUTH_NONE */
        p = put32(p, 0);          /* verifier length */
        p = put32(p, 0);          /* SUCCESS */
        p = put32(p, NFS3_OK);    /* READ3res.status */
        p = put32(p, 0);          /* no post-op attributes */
        p = put32(p, count);      /* READ3res count */
        p = put32(p, 1);          /* eof */
        p = put32(p, count);      /* data length */
        memcpy(p, payload, sizeof(payload) - 1);
        CHECK(sendto(server, reply, sizeof(reply), 0,
                     (struct sockaddr *)&from, fromlen) ==
              (ssize_t)sizeof(reply));

        CHECK(rpc_service(rpc, POLLIN) == 0);
        CHECK(read_calls == 1);
        CHECK(rpc->pdu == NULL);
        if (short_reply) {
                CHECK(read_status == RPC_STATUS_ERROR);
                CHECK(read_error != NULL &&
                      strstr(read_error, "shorter") != NULL);
                CHECK(read_buf[0] == 0);
        } else {
                CHECK(read_status == RPC_STATUS_SUCCESS);
                CHECK(read_res_status == NFS3_OK);
                CHECK(read_count == 12 && read_len == 12 && read_eof == 1);
                CHECK(memcmp(read_buf, payload, sizeof(payload) - 1) == 0);
        }
        rpc_destroy_context(rpc);
        CHECK(read_calls == 1);
        close(server);
}

int main(void)
{
        alarm(10);
        test_unicast();
        test_broadcast_chain();
        test_broadcast_cancel_in_callback();
        test_zero_copy(0);
        test_zero_copy(1);
        puts("PASS: UDP reply completion, broadcast queue and zero-copy READ");
        return 0;
}
#endif
