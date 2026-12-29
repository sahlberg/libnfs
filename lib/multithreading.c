/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2010 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU Lesser General Public License as published by
   the Free Software Foundation; either version 2.1 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU Lesser General Public License for more details.

   You should have received a copy of the GNU Lesser General Public License
   along with this program; if not, see <http://www.gnu.org/licenses/>.
*/
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifdef AROS
#include "aros_compat.h"
#endif

#ifdef PS2_EE
#include "ps2_compat.h"
#endif

#ifdef PS3_PPU
#include "ps3_compat.h"
#endif

#ifdef WIN32
#include <win32/win32_compat.h>
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#ifdef HAVE_POLL_H
#include <poll.h>
#endif

#ifdef HAVE_SYS_TIME_H
#include <sys/time.h>
#endif

#include <errno.h>
#include <string.h>
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-private.h"

#ifdef HAVE_MULTITHREADING

#ifdef WIN32
nfs_tid_t nfs_mt_get_tid(void)
{
    return GetCurrentThreadId();
}
static void* nfs_mt_service_thread(void* arg)
{
    struct nfs_context* nfs = (struct nfs_context*)arg;
    struct pollfd pfd;
    int revents;
    int ret;
    int poll_error;

    nfs->rpc->multithreading_enabled = 1;

    while (!nfs->nfsi->service_thread_stop) {
        pfd.fd = nfs_get_fd(nfs);
        pfd.events = nfs_which_events(nfs);
        pfd.revents = 0;

        poll_error = 0;
        ret = poll(&pfd, 1, 0);
        if (ret < 0) {
            poll_error = WSAGetLastError();
            revents = -1;
        }
        else {
            revents = pfd.revents;
        }
        nfs_service(nfs, revents);
        if (poll_error)
            nfs_set_error(nfs, "Poll failed: Winsock error %d", poll_error);
    }
    return NULL;
}

static DWORD WINAPI service_thread_init(LPVOID lpParam)
{
    HANDLE hStdout;
    struct nfs_context* nfs;

    hStdout = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hStdout == INVALID_HANDLE_VALUE) {
        return 1;
    }
    nfs = (struct nfs_context *)lpParam;
    nfs_mt_service_thread(nfs);
    return 0;
}

int nfs_mt_service_thread_start(struct nfs_context* nfs)
{
    return nfs_mt_service_thread_start_ss(nfs, 0);
}

int nfs_mt_service_thread_start_ss(struct nfs_context* nfs, size_t stack_bytes)
{
    SIZE_T stack = stack_bytes ? (SIZE_T)stack_bytes : (SIZE_T)(1024*1024);
    nfs->nfsi->service_thread_stop = 0;
    nfs->nfsi->service_thread = CreateThread(NULL, stack, service_thread_init, nfs, 0, NULL);
    if (nfs->nfsi->service_thread == NULL) {
        nfs_set_error(nfs, "Failed to start service thread");
        return -1;
    }
    while (nfs->rpc->multithreading_enabled == 0) {
        Sleep(100);
    }
    return 0;
}

void nfs_mt_service_thread_stop(struct nfs_context* nfs)
{
    nfs->nfsi->service_thread_stop = 1;
    while (WaitForSingleObject(nfs->nfsi->service_thread, INFINITE) != WAIT_OBJECT_0);
    nfs->rpc->multithreading_enabled = 0;
}

int nfs_mt_mutex_init(libnfs_mutex_t* mutex)
{
    *mutex = CreateSemaphoreA(NULL, 1, 1, NULL);
    return 0;
}

int nfs_mt_mutex_destroy(libnfs_mutex_t* mutex)
{
    CloseHandle(*mutex);
    return 0;
}

int nfs_mt_mutex_lock(libnfs_mutex_t* mutex)
{
    while (WaitForSingleObject(*mutex, INFINITE) != WAIT_OBJECT_0);
    return 0;
}

int nfs_mt_mutex_unlock(libnfs_mutex_t* mutex)
{
    ReleaseSemaphore(*mutex, 1, NULL);
    return 0;
}

int nfs_mt_sem_init(libnfs_sem_t* sem, int value)
{
    *sem = CreateSemaphoreA(NULL, 0, 16, NULL);
    return 0;
}

int nfs_mt_sem_destroy(libnfs_sem_t* sem)
{
    CloseHandle(*sem);
    return 0;
}

int nfs_mt_sem_post(libnfs_sem_t* sem)
{
    ReleaseSemaphore(*sem, 1, NULL);
    return 0;
}

int nfs_mt_sem_wait(libnfs_sem_t* sem)
{
    while (WaitForSingleObject(*sem, INFINITE) != WAIT_OBJECT_0);
    return 0;
}

#elif defined(HAVE_PTHREAD) /* WIN32 */

#include <unistd.h>
#include <sys/syscall.h>
#if defined(__FreeBSD__) || defined(__DragonFly__)
#include <pthread_np.h>
#endif
#if defined(__NetBSD__)
#include <lwp.h>
#endif

nfs_tid_t nfs_mt_get_tid(void)
{
#ifdef HAVE_PTHREAD_THREADID_NP
        nfs_tid_t tid;
        pthread_threadid_np(NULL, &tid);
        return tid;
#elif defined(__FreeBSD__) || defined(__DragonFly__)
        int tid = pthread_getthreadid_np();
        return tid;
#elif defined(__OpenBSD__)
        pid_t tid = getthrid();
        return tid;
#elif defined(__NetBSD__)
        lwpid_t tid = _lwp_self();
        return tid;
#elif defined(SYS_gettid)
        pid_t tid = syscall(SYS_gettid);
        return tid;
#else
#error "SYS_gettid unavailable on this system"
#endif
}

static void *nfs_mt_service_thread(void *arg)
{
        struct nfs_context *nfs = (struct nfs_context *)arg;
        struct pollfd pfd[2];
        const int evfd = nfs_get_evfd(nfs);
        int nfds;
        int revents;
        int ret;
        int poll_error;

        /*
         * Publish the tid before the flag the starter is waiting on. Note
         * this is a plain store racing with a plain load in
         * nfs_mt_service_thread_start_ss(), as it always has been, so a
         * caller that reads nfs_get_tid() immediately after start returns may
         * still see 0.
         */
        nfs->rpc->tid = nfs_mt_get_tid();
        nfs->rpc->multithreading_enabled = 1;

        while (!nfs->nfsi->service_thread_stop) {
                nfds = 0;
                if (evfd != -1) {
                        pfd[nfds].fd = evfd;
                        pfd[nfds].events = POLLIN;
                        pfd[nfds].revents = 0;
                        nfds++;
                }
                pfd[nfds].fd = nfs_get_fd(nfs);
                pfd[nfds].events = nfs_which_events(nfs);
                pfd[nfds].revents = 0;
                nfds++;

                poll_error = 0;
                ret = poll(pfd, nfds, rpc_get_poll_timeout(nfs->rpc));
                if (ret < 0) {
                        poll_error = errno;
                        revents = -1;
                } else {
                        if (evfd != -1 && pfd[0].revents != 0) {
                                uint64_t evread;

                                /*
                                 * Drain the counter. The wakeup carries no
                                 * information beyond "look again", so any
                                 * failure here just means we re-poll.
                                 */
                                if (read(evfd, &evread, sizeof(evread)) < 0) {
                                        RPC_LOG(nfs->rpc, 2, "read from evfd %d "
                                                "failed: %s", evfd, strerror(errno));
                                }
                        }

                        /* The socket is always the last entry. */
                        revents = pfd[nfds - 1].revents;
                }

                /*
                 * nfs_service() failing is an unusual condition, take a pause
                 * before retrying.
                 */
                ret = nfs_service(nfs, revents);
                if (poll_error)
                        nfs_set_error(nfs, "Poll failed: %s", strerror(poll_error));
                if (ret < 0) {
                        RPC_LOG(nfs->rpc, 2, "Sleeping 5 secs, before retrying!");
                        sleep(5);
                }
        }
        return NULL;
}

int nfs_mt_service_thread_start(struct nfs_context *nfs)
{
        return nfs_mt_service_thread_start_ss(nfs, 0);
}

int nfs_mt_service_thread_start_ss(struct nfs_context *nfs, size_t stack_bytes)
{
        pthread_attr_t attr;
        int ret;

        ret = pthread_attr_init(&attr);
        if (ret != 0) {
                nfs_set_error(nfs, "pthread_attr_init failed: %s", strerror(ret));
                return -1;
        }

        if (stack_bytes != 0) {
                /*
                 * Report a rejected size rather than silently handing back a
                 * default stack, since the caller asked for a bigger one to
                 * survive deeply recursive zdr decoding.
                 */
                ret = pthread_attr_setstacksize(&attr, stack_bytes);
                if (ret != 0) {
                        nfs_set_error(nfs, "Failed to set service thread stack "
                                      "size to %zu bytes: %s",
                                      stack_bytes, strerror(ret));
                        pthread_attr_destroy(&attr);
                        return -1;
                }
        }

        nfs->nfsi->service_thread_stop = 0;
        ret = pthread_create(&nfs->nfsi->service_thread, &attr,
                             &nfs_mt_service_thread, nfs);
        pthread_attr_destroy(&attr);
        if (ret != 0) {
                nfs_set_error(nfs, "Failed to start service thread: %s",
                              strerror(ret));
                return -1;
        }
        while (nfs->rpc->multithreading_enabled == 0) {
                struct timespec ts = {0, 1000000};
                nanosleep(&ts, NULL);
        }
        return 0;
}

void nfs_mt_service_thread_stop(struct nfs_context *nfs)
{
        /*
         * Signal the service thread to stop, then poke the wakeup fd so it
         * notices now instead of after its poll timeout.
         * multithreading_enabled must stay set until it is gone, or it can
         * skip the unlock of a mutex that it holds.
         */
        nfs->nfsi->service_thread_stop = 1;
        rpc_wakeup_service_thread(nfs->rpc);
        pthread_join(nfs->nfsi->service_thread, NULL);
        nfs->rpc->multithreading_enabled = 0;
}

/*
 * If this is enabled we check for the following locking violations, at the
 * (slight) cost of performance:
 * - Thread holding the lock again tries to lock.
 * - Thread not holding the lock tries to unlock.
 *
 * This is very useful for catching any coding errors.
 * The performance hit is not very significant so you can leave it enabled,
 * but if you really care then once the code has been vetted, this can be
 * undef'ed to get the perf back.
 */
#define DEBUG_PTHREAD_LOCKING_VIOLATIONS

int nfs_mt_mutex_init(libnfs_mutex_t *mutex)
{
        int ret;
#ifdef DEBUG_PTHREAD_LOCKING_VIOLATIONS
        pthread_mutexattr_t attr;

        ret = pthread_mutexattr_init(&attr);
        if (ret != 0) {
                LOG("pthread_mutexattr_init() failed: %d (%s)", ret, strerror(ret));
                assert(0);
                return ret;
        }

        ret = pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK);
        if (ret != 0) {
                LOG("pthread_mutexattr_settype() failed: %d (%s)", ret, strerror(ret));
                assert(0);
                return ret;
        }

        ret = pthread_mutex_init(mutex, &attr);
        if (ret != 0) {
                LOG("pthread_mutex_init() failed: %d (%s)", ret, strerror(ret));
                assert(0);
                return ret;
        }
#else
        ret = pthread_mutex_init(mutex, NULL);
        assert(ret == 0);
#endif
        return ret;
}

int nfs_mt_mutex_destroy(libnfs_mutex_t *mutex)
{
        return pthread_mutex_destroy(mutex);
}

int nfs_mt_mutex_lock(libnfs_mutex_t *mutex)
{
        const int ret = pthread_mutex_lock(mutex);

        if (ret != 0) {
                LOG("pthread_mutex_lock() failed: %d (%s)", ret, strerror(ret));
                assert(0);
        }

        return ret;
}

int nfs_mt_mutex_unlock(libnfs_mutex_t *mutex)
{
        const int ret = pthread_mutex_unlock(mutex);

        if (ret != 0) {
                LOG("pthread_mutex_unlock() failed: %d (%s)", ret, strerror(ret));
                assert(0);
        }

        return ret;
}

#if defined(__APPLE__) && defined(HAVE_DISPATCH_DISPATCH_H)
int nfs_mt_sem_init(libnfs_sem_t *sem, int value)
{
        if ((*sem = dispatch_semaphore_create(value)) != NULL)
                return 0;
        return -1;
}

int nfs_mt_sem_destroy(libnfs_sem_t *sem)
{
        dispatch_release(*sem);
        return 0;
}

int nfs_mt_sem_post(libnfs_sem_t *sem)
{
        dispatch_semaphore_signal(*sem);
        return 0;
}

int nfs_mt_sem_wait(libnfs_sem_t *sem)
{
        dispatch_semaphore_wait(*sem, DISPATCH_TIME_FOREVER);
        return 0;
}

#else
int nfs_mt_sem_init(libnfs_sem_t *sem, int value)
{
        return sem_init(sem, 0, value);
}

int nfs_mt_sem_destroy(libnfs_sem_t *sem)
{
        return sem_destroy(sem);
}

int nfs_mt_sem_post(libnfs_sem_t *sem)
{
        return sem_post(sem);
}

int nfs_mt_sem_wait(libnfs_sem_t *sem)
{
        int ret;

        /* A signal handler must not look like a successful wait */
        do {
                ret = sem_wait(sem);
        } while (ret == -1 && errno == EINTR);

        return ret;
}
#endif

#endif /* HAVE_PTHREAD */

#endif /* HAVE_MULTITHREADING */

