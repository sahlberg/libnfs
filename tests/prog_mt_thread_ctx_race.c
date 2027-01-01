/*
 * Multithreading regressions on a shared nfs_context:
 *   1. Concurrent sync calls from newly spawned threads racing with
 *      nfs_init_cb_data() and nfs_get_error() on nfsi->thread_ctx.
 *   2. Concurrent nfs_set_error() freeing error_string while another thread
 *      reads the pointer returned by nfs_get_error() (use-after-free).
 *   3. RPC timeout in rpc_timeout_scan() invoking nfs_set_error() from the
 *      service thread while rpc->rpc_mutex is already held (self-deadlock).
 *   4. A timeout callback that sets an rpc error and queues a new request.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#if defined(WIN32) || !defined(HAVE_MULTITHREADING)
int main(void) { return 77; }
#else
#include <errno.h>
#include <pthread.h>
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

static struct nfs_context *g_nfs;

#ifdef HAVE_STDATOMIC_H
static atomic_int g_stop;
#define STOP_LOAD()  atomic_load(&g_stop)
#define STOP_STORE(v) atomic_store(&g_stop, (v))
#else
static volatile int g_stop;
#define STOP_LOAD()  (g_stop)
#define STOP_STORE(v) (g_stop = (v))
#endif

static void *fresh_sync_worker(void *arg)
{
        volatile unsigned long sink = 0;
        int i;

        (void)arg;
        /* Readonly mount fails synchronously after nfs_init_cb_data(). */
        CHECK(nfs_chown(g_nfs, "/readonly", 0, 0) == -EROFS);
        for (i = 0; i < 32; i++) {
                const char *err = nfs_get_error(g_nfs);
                CHECK(err != NULL);
                sink += strlen(err);
        }
        (void)sink;
        return NULL;
}

static void *steady_sync_worker(void *arg)
{
        (void)arg;
        while (!STOP_LOAD()) {
                CHECK(nfs_chown(g_nfs, "/steady", 0, 0) == -EROFS);
        }
        return NULL;
}

static void *error_reader(void *arg)
{
        volatile unsigned long sink = 0;

        (void)arg;
        while (!STOP_LOAD()) {
                const char *err = nfs_get_error(g_nfs);
                size_t len, i;

                CHECK(err != NULL);
                len = strlen(err);
                for (i = 0; i < len; i++) {
                        sink += (unsigned char)err[i];
                }
        }
        (void)sink;
        return NULL;
}

static void *error_churner(void *arg)
{
        unsigned int k = 0;

        (void)arg;
        while (!STOP_LOAD()) {
                char payload[512];
                size_t n = 16 + (k++ % (sizeof(payload) - 32));
                void *recycle;

                memset(payload, 'E', n);
                payload[n] = '\0';
                nfs_set_error(g_nfs, "service diagnostic: %s", payload);

                recycle = malloc(1024);
                if (recycle != NULL) {
                        memset(recycle, 0x5a, 1024);
                        free(recycle);
                }
        }
        return NULL;
}

/* 1. thread_ctx list traversal/insert race + 2. error_string UAF race */
static void test_thread_ctx_and_error_uaf(void)
{
        pthread_t readers[4];
        pthread_t steady[2];
        pthread_t churn;
        int i, r;

        g_nfs = nfs_init_context();
        CHECK(g_nfs != NULL);
        nfs_set_readonly(g_nfs, 1);
        nfs_set_error(g_nfs, "initial diagnostic");
        CHECK(nfs_mt_service_thread_start(g_nfs) == 0);

        STOP_STORE(0);
        for (i = 0; i < 4; i++) {
                CHECK(pthread_create(&readers[i], NULL, error_reader, NULL) == 0);
        }
        for (i = 0; i < 2; i++) {
                CHECK(pthread_create(&steady[i], NULL, steady_sync_worker, NULL) == 0);
        }
        CHECK(pthread_create(&churn, NULL, error_churner, NULL) == 0);

        for (r = 0; r < 60; r++) {
                pthread_t batch[6];

                for (i = 0; i < 6; i++) {
                        CHECK(pthread_create(&batch[i], NULL, fresh_sync_worker, NULL) == 0);
                }
                for (i = 0; i < 6; i++) {
                        CHECK(pthread_join(batch[i], NULL) == 0);
                }
        }

        STOP_STORE(1);
        CHECK(pthread_join(churn, NULL) == 0);
        for (i = 0; i < 2; i++) {
                CHECK(pthread_join(steady[i], NULL) == 0);
        }
        for (i = 0; i < 4; i++) {
                CHECK(pthread_join(readers[i], NULL) == 0);
        }

        nfs_mt_service_thread_stop(g_nfs);
        nfs_destroy_context(g_nfs);
        g_nfs = NULL;
}

/*
 * 3. Timeout callback invoked from rpc_timeout_scan() on the service thread
 *    while rpc->rpc_mutex is held must not self-deadlock in nfs_set_error().
 */
static void test_mt_timeout_callback(void)
{
        struct nfs_context *nfs;
        struct rpc_context *rpc;
        struct nfsfh fh;
        struct nfs_stat_64 st;
        int pair[2];
        int ret;

        memset(&fh, 0, sizeof(fh));
        nfs = nfs_init_context();
        CHECK(nfs != NULL);
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);

        rpc = nfs_get_rpc_context(nfs);
        rpc_set_fd(rpc, pair[0]);
        rpc->is_connected = 1;
        /* 1s timeout, retrans=0 so rpc_timeout_scan() fails the PDU at ~1s */
        rpc_set_resiliency(rpc, 0, 1000, 0);
        nfs_set_poll_timeout(nfs, 50);

        CHECK(nfs_mt_service_thread_start(nfs) == 0);
        ret = nfs_fstat64(nfs, &fh, &st);
        CHECK(ret == -EINTR);
        CHECK(strstr(nfs_get_error(nfs), "Command timed out") != NULL);
        CHECK(!strcmp(rpc_get_error(rpc), "command timed out"));

        nfs_mt_service_thread_stop(nfs);
        nfs_destroy_context(nfs);
        close(pair[1]);
}

static void retry_cb(struct rpc_context *rpc, int status, void *data,
                     void *private_data)
{
        int *calls = private_data;

        (void)data;
        CHECK(status == RPC_STATUS_TIMEOUT);
        CHECK(!strcmp(rpc_get_error(rpc), "command timed out"));
        if (++*calls == 1) {
                rpc_set_error(rpc, "set by the callback");
                CHECK(rpc_null_task(rpc, 100003, 3, retry_cb, calls) != NULL);
                return;
        }
        STOP_STORE(1);
}

/* 4. rpc_timeout_scan() must not hold rpc_mutex when it calls back */
static void test_mt_timeout_retry(void)
{
        struct nfs_context *nfs = nfs_init_context();
        struct rpc_context *rpc;
        int pair[2], calls = 0;

        CHECK(nfs != NULL);
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
        rpc = nfs_get_rpc_context(nfs);
        rpc_set_fd(rpc, pair[0]);
        rpc->is_connected = 1;
        rpc_set_resiliency(rpc, 0, 1000, 0);
        nfs_set_poll_timeout(nfs, 50);

        STOP_STORE(0);
        CHECK(nfs_mt_service_thread_start(nfs) == 0);
        CHECK(rpc_null_task(rpc, 100003, 3, retry_cb, &calls) != NULL);
        while (!STOP_LOAD()) {
                usleep(10000);
        }
        nfs_mt_service_thread_stop(nfs);
        CHECK(calls == 2 && rpc_queue_length(rpc) == 0);
        nfs_destroy_context(nfs);
        close(pair[1]);
}

int main(void)
{
        alarm(30);
        test_thread_ctx_and_error_uaf();
        test_mt_timeout_callback();
        test_mt_timeout_retry();
        puts("PASS: multithreaded thread_ctx, error_string and timeout");
        return 0;
}
#endif
