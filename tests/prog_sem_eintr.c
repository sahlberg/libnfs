/* A signal handler must not make nfs_mt_sem_wait() return early. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#if defined(WIN32) || !defined(HAVE_MULTITHREADING)
int main(void) { return 77; }
#else
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-private.h"

#define CHECK(x) do { if (!(x)) { \
        fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); exit(1); \
} } while (0)

static libnfs_sem_t sem;
static pthread_t waiter;
static volatile sig_atomic_t signals;
static int posted;

static void handler(int sig)
{
        (void)sig;
        signals++;
}

static void *poster(void *arg)
{
        int i;

        (void)arg;
        for (i = 0; i < 20; i++) {
                usleep(10000);
                CHECK(pthread_kill(waiter, SIGUSR1) == 0);
        }
        usleep(10000);
        __atomic_store_n(&posted, 1, __ATOMIC_SEQ_CST);
        CHECK(nfs_mt_sem_post(&sem) == 0);
        return NULL;
}

int main(void)
{
        struct sigaction sa;
        pthread_t thread;

        /* No SA_RESTART, so that sem_wait() is interrupted */
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = handler;
        CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);

        waiter = pthread_self();
        CHECK(nfs_mt_sem_init(&sem, 0) == 0);
        CHECK(pthread_create(&thread, NULL, poster, NULL) == 0);
        CHECK(nfs_mt_sem_wait(&sem) == 0);
        CHECK(__atomic_load_n(&posted, __ATOMIC_SEQ_CST) == 1);
        CHECK(signals > 0);
        CHECK(pthread_join(thread, NULL) == 0);
        CHECK(nfs_mt_sem_destroy(&sem) == 0);
        return 0;
}
#endif
