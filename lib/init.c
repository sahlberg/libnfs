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

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#ifdef HAVE_STRINGS_H
#include <strings.h>
#endif

#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>
#include <assert.h>
#include <fcntl.h>
#include <time.h>
#ifdef HAVE_SYS_EVENTFD_H
#include <sys/eventfd.h>
#endif

#include "slist.h"
#include "libnfs-zdr.h"
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-private.h"

#ifdef HAVE_LIBKRB5
#include "krb5-wrapper.h"
#endif

#ifndef discard_const
#define discard_const(ptr) ((void *)((intptr_t)(ptr)))
#endif

static const char *oom = "out of memory";

/*
 * A monotonic clock: CLOCK_MONOTONIC_COARSE where there is one, else
 * CLOCK_MONOTONIC, as on macOS, else GetTickCount64() on Windows. Only
 * without any of them do we fall back to time(), in whole seconds, see
 * RPC_CLOCK_IN_SECONDS.
 */
#if defined(HAVE_CLOCK_GETTIME)
#define RPC_CLOCK CLOCK_MONOTONIC_COARSE
#elif defined(HAVE_CLOCK_MONOTONIC)
#define RPC_CLOCK CLOCK_MONOTONIC
#endif

uint64_t rpc_current_time(void)
{
#if defined(RPC_CLOCK)
	struct timespec tp;

	clock_gettime(RPC_CLOCK, &tp);
	return (uint64_t)tp.tv_sec * 1000 + tp.tv_nsec / 1000000;
#elif defined(WIN32)
	return GetTickCount64();
#else
	return (uint64_t)time(NULL) * 1000;
#endif
}

uint64_t rpc_current_time_us(void)
{
#if defined(RPC_CLOCK)
	struct timespec tp;

	clock_gettime(RPC_CLOCK, &tp);
	return (uint64_t)tp.tv_sec * 1000000 + tp.tv_nsec / 1000;
#elif defined(WIN32)
	return GetTickCount64() * 1000;
#else
	return (uint64_t)time(NULL) * 1000000;
#endif
}
#ifdef HAVE_CLOCK_GETTIME
/*
 * This returns time in microseconds since epoch.
 */
uint64_t rpc_wallclock_time(void)
{
	struct timespec tp;

	clock_gettime(CLOCK_REALTIME, &tp);
	return (uint64_t)tp.tv_sec * 1000000 + tp.tv_nsec / 1000;
}
#endif

int rpc_set_hash_size(struct rpc_context *rpc, int hashes)
{
	uint32_t i;

#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */
        rpc->num_hashes = hashes;
        free(rpc->waitpdu);
	rpc->waitpdu = malloc(sizeof(struct rpc_queue) * rpc->num_hashes);
        if (rpc->waitpdu == NULL) {
                return -1;
        }
	for (i = 0; i < rpc->num_hashes; i++)
		rpc_reset_queue(&rpc->waitpdu[i]);
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */
        return 0;
}

int nfs_set_hash_size(struct nfs_context *nfs, int hashes)
{
        return rpc_set_hash_size(nfs->rpc, hashes);
}

struct rpc_context *rpc_init_context(void)
{
	struct rpc_context *rpc;
	static uint32_t salt = 0;

	rpc = calloc(1, sizeof(struct rpc_context));
	if (rpc == NULL) {
		return NULL;
	}

	if (rpc_set_hash_size(rpc, DEFAULT_HASHES)) {
                free(rpc);
		return NULL;
	}

	rpc->magic = RPC_CONTEXT_MAGIC;
        rpc->inpos  = 0;
        rpc->state = READ_RM;

#ifdef HAVE_MULTITHREADING
	nfs_mt_mutex_init(&rpc->rpc_mutex);
	nfs_mt_mutex_init(&rpc->nfs40_renew_mutex);
#ifdef HAVE_RDMA
	nfs_mt_mutex_init(&rpc->rdma_mutex);
#endif /* HAVE_RDMA */
#ifdef HAVE_NFS4_2
	nfs4_session_mutex_init(rpc);
#endif /* HAVE_NFS4_2 */
#ifndef HAVE_STDATOMIC_H
	nfs_mt_mutex_init(&rpc->atomic_int_mutex);
#endif
#endif /* HAVE_MULTITHREADING */

        /*
         * eventfd used to tell the service thread that a PDU is waiting to be
         * sent. Only useful where we have both eventfd() and a service thread
         * to wake; elsewhere evfd stays -1 and we rely on the poll timeout.
         */
        rpc->evfd = -1;
#ifdef LIBNFS_EVENTFD_WAKEUP
        rpc->evfd = eventfd(0, EFD_NONBLOCK);
        if (rpc->evfd == -1) {
                /*
                 * Not fatal. Without it the service thread still picks work up
                 * on its poll timeout, so degrade instead of failing the
                 * context.
                 */
                LOG("eventfd() failed: %s, service thread wakeups disabled",
                    strerror(errno));
        }
#endif

 	rpc->auth = authunix_create_default();
	if (rpc->auth == NULL) {
	        close(rpc->evfd);
		free(rpc->waitpdu);
		free(rpc);
		return NULL;
	}
	// Add PID to rpc->xid for easier debugging, making sure to cast
	// pid to 32-bit type to avoid invalid left-shifts.
	rpc->xid = salt + (uint32_t)rpc_current_time() + ((uint32_t)getpid() << 16);
	salt += 0x01000000;
	rpc->fd = -1;
	rpc->reconnect_write_fd = -1;
	rpc->tcp_syncnt = RPC_PARAM_UNDEFINED;
#if defined(WIN32) || defined(ANDROID) || defined(PS3_PPU)
	rpc->uid = 65534;
	rpc->gid = 65534;
#else
	rpc->uid = getuid();
	rpc->gid = getgid();
#endif
	rpc_reset_queue(&rpc->outqueue);
	/* Default is no limit */
	rpc->max_waitpdu_len = 0;

	/*
	 * Default RPC timeout is 60 secs, but it will later be updated if user
	 * has passed the timeo=<int> mount option. Another way to set the RPC
	 * timeout is by calling the nfs_set_timeout()/rpc_set_timeout()
	 * function but the mount option should be prefered by new users.
	 */
	rpc->timeout = 60 * 1000;

	/*
	 * Default value of retrans starts as 0, i.e., no retries.
	 * Only after mount completes successfully and the rpc_context is used
	 * for NFS requests, do we set rpc->retrans to the value set by retrans=<int>
	 * mount parameter. See rpc_set_resiliency().
	 */
	rpc->retrans = 0;

	/* Default is to timeout after 100ms of poll(2) */
	rpc->poll_timeout = 100;

	return rpc;
}

static int
is_nonblocking(int s)
{
#if defined(WIN32)
    return 0;
#else
	int v;
	v = fcntl(s, F_GETFL, 0);
	return (v & O_NONBLOCK) != 0;
#endif
}

struct rpc_context *rpc_init_server_context(int s)
{
	struct rpc_context *rpc;

	rpc = calloc(1, sizeof(struct rpc_context));
	if (rpc == NULL) {
		return NULL;
	}

	rpc->magic = RPC_CONTEXT_MAGIC;

	rpc->is_server_context = 1;
	rpc->fd = s;
	rpc->reconnect_write_fd = -1;
	/*
	 * Server contexts have no service thread to wake. Without this the
	 * calloc() above would leave evfd at 0, i.e. stdin, and we would both
	 * write wakeups into it and close it in rpc_destroy_context().
	 */
	rpc->evfd = -1;
	rpc->is_connected = 1;

	rpc->is_nonblocking = is_nonblocking(s);

        rpc->is_udp = rpc_is_udp_socket(rpc);
	rpc_reset_queue(&rpc->outqueue);

#ifdef HAVE_MULTITHREADING
        nfs_mt_mutex_init(&rpc->rpc_mutex);
        nfs_mt_mutex_init(&rpc->nfs40_renew_mutex);
#ifdef HAVE_RDMA
        nfs_mt_mutex_init(&rpc->rdma_mutex);
#endif /* HAVE_RDMA */
#ifdef HAVE_NFS4_2
        nfs4_session_mutex_init(rpc);
#endif /* HAVE_NFS4_2 */
#ifndef HAVE_STDATOMIC_H
	nfs_mt_mutex_init(&rpc->atomic_int_mutex);
#endif
#endif /* HAVE_MULTITHREADING */
	return rpc;
}

#ifdef HAVE_SO_BINDTODEVICE
void rpc_set_interface(struct rpc_context *rpc, const char *ifname)
{
	/*
	 * This only copies the interface information into the RPC
	 * structure.  It doesn't stop whatever interface is being used. The
	 * connection needs to be restarted for that happen. In other words,
	 * set this before you connect.
	 */
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	if (ifname) {
		/*
		 * Allow at one-less character just-in-case IFNAMSIZ for
		 * the defined platform does not include the NUL-terminator.
		 */
		strncpy(rpc->ifname, ifname, sizeof(rpc->ifname) - 1);
	}
}
#endif

void rpc_set_debug(struct rpc_context *rpc, int level)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	rpc->debug = level;
}

struct rpc_context *rpc_init_udp_context(void)
{
	struct rpc_context *rpc;

	rpc = rpc_init_context();
	if (rpc != NULL) {
		rpc->is_udp = 1;
	}

	return rpc;
}

int rpc_set_gss3_label(struct rpc_context *rpc, const char *label)
{
#ifdef HAVE_LIBKRB5
        free(rpc->gss3_label);
        rpc->gss3_label = NULL;
        rpc->gss3_label_len = 0;

        if (label == NULL || *label == '\0') {
                return 0;
        }
        rpc->gss3_label = strdup(label);
	if (rpc->gss3_label == NULL) {
		rpc_set_error(rpc,
			      "Out of memory: Failed to allocate the label");
		return -1;
	}
        rpc->gss3_label_len = strlen(label);
        return 0;
#else
        rpc_set_error(rpc, "RPCSEC_GSSv3 labels need libnfs built with "
                      "krb5 support");
        return -1;
#endif
}

#ifdef HAVE_LIBKRB5
static void rpc_gss3_free_privileges(struct rpc_context *rpc)
{
        int i;

        for (i = 0; i < rpc->gss3_nprivs; i++) {
                free(rpc->gss3_privs[i].name);
                free(rpc->gss3_privs[i].data);
        }
        free(rpc->gss3_privs);
        rpc->gss3_privs = NULL;
        rpc->gss3_nprivs = 0;
}
#endif /* HAVE_LIBKRB5 */

int rpc_gss3_add_privilege(struct rpc_context *rpc, const char *name,
                           const void *data, size_t len)
{
#ifdef HAVE_LIBKRB5
        struct rpc_gss3_priv *privs, *priv;

        if (name == NULL) {
                rpc_gss3_free_privileges(rpc);
                return 0;
        }
        if (len > UINT32_MAX) {
                rpc_set_error(rpc, "RPCSEC_GSSv3 privilege data too large");
                return -1;
        }
        privs = realloc(rpc->gss3_privs,
                        (rpc->gss3_nprivs + 1) * sizeof(*privs));
        if (privs == NULL) {
                rpc_set_error(rpc, "Out of memory: Failed to allocate the "
                              "privilege");
                return -1;
        }
        rpc->gss3_privs = privs;
        priv = &privs[rpc->gss3_nprivs];
        priv->name = strdup(name);
        priv->data = malloc(len ? len : 1);
        if (priv->name == NULL || priv->data == NULL) {
                free(priv->name);
                free(priv->data);
                rpc_set_error(rpc, "Out of memory: Failed to allocate the "
                              "privilege");
                return -1;
        }
        if (len) {
                memcpy(priv->data, data, len);
        }
        priv->len = (uint32_t)len;
        rpc->gss3_nprivs++;
        return 0;
#else
        rpc_set_error(rpc, "RPCSEC_GSSv3 needs libnfs built with krb5 "
                      "support");
        return -1;
#endif
}

int rpc_get_gss3_privileges_bound(struct rpc_context *rpc)
{
#ifdef HAVE_LIBKRB5
        return rpc->gss3_nprivs_bound;
#else
        return 0;
#endif
}

int rpc_set_gss3_host(struct rpc_context *rpc, const char *principal)
{
#ifdef HAVE_LIBKRB5
        free(rpc->gss3_host);
        rpc->gss3_host = NULL;

        if (principal == NULL || *principal == '\0') {
                return 0;
        }
        rpc->gss3_host = strdup(principal);
	if (rpc->gss3_host == NULL) {
		rpc_set_error(rpc,
			      "Out of memory: Failed to allocate the principal");
		return -1;
	}
        return 0;
#else
        rpc_set_error(rpc, "RPCSEC_GSSv3 needs libnfs built with krb5 "
                      "support");
        return -1;
#endif
}

int rpc_set_username(struct rpc_context *rpc, const char *username)
{
#ifdef HAVE_LIBKRB5
        free(discard_const(rpc->username));
        rpc->username = NULL;
                
        if (username == NULL) {
                return 0;
        }
        rpc->username = strdup(username);
	if (rpc->username == NULL) {
		rpc_set_error(rpc,
			      "Out of memory: Failed to allocate username");
		return -1;
	}
#endif
        return 0;
}

void rpc_set_auth(struct rpc_context *rpc, struct AUTH *auth)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	if (rpc->auth != NULL) {
		auth_destroy(rpc->auth);
	}
	rpc->auth = auth;
}

static void rpc_set_uid_gid(struct rpc_context *rpc, int uid, int gid) {
	if (uid != rpc->uid || gid != rpc->gid) {
		struct AUTH *auth = libnfs_authunix_create("libnfs", uid, gid, 0, NULL);
		if (auth != NULL) {
			rpc_set_auth(rpc, auth);
			rpc->uid = uid;
			rpc->gid = gid;
		}
	}
}

void rpc_set_uid(struct rpc_context *rpc, int uid) {
	rpc_set_uid_gid(rpc, uid, rpc->gid);
}

void rpc_set_gid(struct rpc_context *rpc, int gid) {
	rpc_set_uid_gid(rpc, rpc->uid, gid);
}

void rpc_set_auxiliary_gids(struct rpc_context *rpc, uint32_t len, uint32_t* gids) {
	struct AUTH *auth = libnfs_authunix_create("libnfs", rpc->uid, rpc->gid, len, gids);
	if (auth != NULL) {
		rpc_set_auth(rpc, auth);
	}
}

void rpc_set_error(struct rpc_context *rpc, const char *error_string, ...)
{
        va_list ap;
	char *old_error_string = NULL;
        
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */
	rpc->error_generation++;
	old_error_string = rpc->error_string;
        va_start(ap, error_string);
	rpc->error_string = malloc(1024);
        if (rpc->error_string == NULL) {
                rpc->error_string = discard_const(oom);
                va_end(ap);
                goto finished;
        }
	vsnprintf(rpc->error_string, 1024, error_string, ap);
        va_end(ap);

	RPC_LOG(rpc, 1, "error: %s", rpc->error_string);

 finished:
        if (old_error_string && old_error_string != oom) {
                free(old_error_string);
        }
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */
}

void rpc_set_error_locked(struct rpc_context *rpc, const char *error_string, ...)
{
	va_list ap;
	char *old_error_string = rpc->error_string;

	rpc->error_generation++;

	va_start(ap, error_string);
	rpc->error_string = malloc(1024);
        if (rpc->error_string == NULL) {
                /*
                 * old_error_string may already be the static oom string from
                 * an earlier failure here, and that must not be freed.
                 */
                if (old_error_string && old_error_string != oom) {
                        free(old_error_string);
                }
                rpc->error_string = discard_const(oom);
                va_end(ap);
                return;
        }
	vsnprintf(rpc->error_string, 1024, error_string, ap);
	va_end(ap);

	RPC_LOG(rpc, 1, "error: %s", rpc->error_string);

        if (old_error_string && old_error_string != oom) {
                free(old_error_string);
        }
}

char *rpc_get_error(struct rpc_context *rpc)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	return rpc->error_string ? rpc->error_string : "";
}

struct rpc_pdu *rpc_get_pdu(struct rpc_context *rpc)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	return rpc->pdu;
}

void rpc_get_stats(struct rpc_context *rpc, struct rpc_stats *stats)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */

        /*
         * outqueue_len is maintained as the queue changes, waitpdu_len is
         * only mirrored into the stats when the caller asks for them.
         */
        rpc->stats.waitpdu_len = rpc->waitpdu_len;
        *stats = rpc->stats;

#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */

        return;
}

static void rpc_purge_all_pdus(struct rpc_context *rpc, int status, const char *error)
{
	struct rpc_queue outqueue;
	struct rpc_pdu *pdu;
	int i;

	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	/* Remove all entries from each queue before cancellation to prevent
	 * the callbacks manipulating entries that are about to be removed.
	 *
	 * This code assumes that the callbacks will not enqueue any new
	 * pdus when called.
	 */

#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */
	outqueue = rpc->outqueue;

#ifdef HAVE_NFS4_2
        if (outqueue.tail) {
                outqueue.tail->next = rpc->nfs4_delay_queue.head;
        } else {
                outqueue.head = rpc->nfs4_delay_queue.head;
        }
        rpc_reset_queue(&rpc->nfs4_delay_queue);
        rpc->nfs4_delay_queue_len = 0;
#endif

	rpc_reset_queue(&rpc->outqueue);
	rpc->stats.outqueue_len = 0;
#ifdef HAVE_MULTITHREADING
        /*
         * Drop the lock before running the callbacks. They end up in
         * nfs_set_error(), which takes rpc_mutex itself, and relocking an
         * error-checking mutex aborts the process. The queue was emptied
         * above, so the snapshot is private to this thread and needs no
         * lock. This mirrors what the waitpdu loop below already does.
         */
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */
	while ((pdu = outqueue.head) != NULL) {
		outqueue.head = pdu->next;
                pdu->next = NULL;
                if (pdu->cb) {
                        pdu->cb(rpc, status, (void *) error, pdu->private_data);
                }
		rpc_free_pdu(rpc, pdu);
	}

	for (i = 0; i < rpc->num_hashes; i++) {
		struct rpc_queue waitqueue;

#ifdef HAVE_MULTITHREADING
                if (rpc->multithreading_enabled) {
                        nfs_mt_mutex_lock(&rpc->rpc_mutex);
                }
#endif /* HAVE_MULTITHREADING */
		waitqueue = rpc->waitpdu[i];
		rpc_reset_queue(&rpc->waitpdu[i]);
		/*
		 * The queues are being emptied, so the accounting has to go
		 * with them, exactly as outqueue_len does above. Leaving it
		 * stale stalls rpc_write_to_socket() forever once the caller
		 * has set a max_waitpdu_len.
		 */
		rpc->waitpdu_len = 0;
#ifdef HAVE_MULTITHREADING
                if (rpc->multithreading_enabled) {
                        nfs_mt_mutex_unlock(&rpc->rpc_mutex);
                }
#endif /* HAVE_MULTITHREADING */
		while((pdu = waitqueue.head) != NULL) {
			waitqueue.head = pdu->next;
			pdu->next = NULL;
                        if (pdu->cb) {
                                pdu->cb(rpc, status, (void *) error, pdu->private_data);
                        }
			rpc_free_pdu(rpc, pdu);
		}
	}

	assert(!rpc->outqueue.head);
}

/* The reply being read is in no queue, so the purge does not see it. */
void rpc_fail_reading_pdu(struct rpc_context *rpc, int status, const char *error)
{
	struct rpc_pdu *pdu = rpc->pdu;

	if (pdu == NULL) {
		return;
	}
	rpc->pdu = NULL;
	if (pdu->cb) {
		pdu->cb(rpc, status, (void *) error, pdu->private_data);
	}
	rpc_free_pdu(rpc, pdu);
}

void rpc_error_all_pdus(struct rpc_context *rpc, const char *error)
{
	rpc_purge_all_pdus(rpc, RPC_STATUS_ERROR, error);
}

void rpc_free_all_fragments(struct rpc_context *rpc)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	free(rpc->fragments);
	rpc->fragments = NULL;
	rpc->fragments_alloc = 0;
	rpc->fragments_size = 0;
}

/*
 * The peer chooses how many fragments a record has, so keep them in one buffer
 * that doubles when it is full. The caller limits the size of the record.
 */
int rpc_add_fragment(struct rpc_context *rpc, char *data, uint32_t size)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	if (size > rpc->fragments_alloc - rpc->fragments_size) {
		uint32_t alloc = 2 * rpc->fragments_alloc;
		char *buf;

		if (alloc < rpc->fragments_size + size) {
			alloc = rpc->fragments_size + size;
		}
		buf = realloc(rpc->fragments, alloc);
		if (buf == NULL) {
			return -1;
		}
		rpc->fragments = buf;
		rpc->fragments_alloc = alloc;
	}

	memcpy(rpc->fragments + rpc->fragments_size, data, size);
	rpc->fragments_size += size;
	return 0;
}

void rpc_destroy_context(struct rpc_context *rpc)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

#ifdef HAVE_MULTITHREADING
	if (rpc->service_cb) {
		rpc_cb cb = rpc->service_cb;

		rpc->service_cb = NULL;
		cb(rpc, RPC_STATUS_CANCEL, NULL, rpc->service_data);
	}
#endif /* HAVE_MULTITHREADING */
	rpc_nfs40_stop_renew(rpc);
	rpc_cancel_connect(rpc);
	rpc_fail_reading_pdu(rpc, RPC_STATUS_CANCEL, NULL);
	rpc_purge_all_pdus(rpc, RPC_STATUS_CANCEL, NULL);
	if (rpc->nfs40_renew_auth) {
		auth_destroy(rpc->nfs40_renew_auth);
	}

#ifdef HAVE_NFS4_2
        /* The session, if any, dies with the connection it lived on. */
        nfs4_session_destroy(rpc);
        nfs4_session_mutex_destroy(rpc);
#endif /* HAVE_NFS4_2 */

	rpc_free_all_fragments(rpc);

        while (rpc->endpoints) {
                struct rpc_endpoint *next = rpc->endpoints->next;

                free(rpc->endpoints);
                rpc->endpoints = next;
        }

        if (rpc->auth) {
                auth_destroy(rpc->auth);
                rpc->auth =NULL;
        }

#ifdef HAVE_RDMA
	rpc_rdma_teardown(rpc);
#endif /* HAVE_RDMA */
	if (rpc->reconnect_write_fd != -1)
		close(rpc->reconnect_write_fd);
	if (rpc->old_fd && rpc->old_fd != rpc->fd)
		close(rpc->old_fd);
	if (rpc->fd != -1) {
 		close(rpc->fd);
	}

	if (rpc->evfd != -1) {
		close(rpc->evfd);
        }

	if (rpc->error_string && rpc->error_string != oom) {
		free(rpc->error_string);
		rpc->error_string = NULL;
	}

        free(rpc->waitpdu);
        rpc->waitpdu = NULL;
	free(rpc->inbuf);
	rpc->inbuf = NULL;

	rpc->magic = 0;
#ifdef HAVE_MULTITHREADING
        nfs_mt_mutex_destroy(&rpc->rpc_mutex);
        nfs_mt_mutex_destroy(&rpc->nfs40_renew_mutex);
#ifdef HAVE_RDMA
        nfs_mt_mutex_destroy(&rpc->rdma_mutex);
#endif /* HAVE_RDMA */
#ifndef HAVE_STDATOMIC_H
        nfs_mt_mutex_destroy(&rpc->atomic_int_mutex);
#endif
#endif /* HAVE_MULTITHREADING */
#ifdef HAVE_LIBKRB5
        if (rpc->auth_data) {
                krb5_free_auth_data(rpc->auth_data);
        }
        free(discard_const(rpc->username));
        free(rpc->context);
        free(rpc->gss3_label);
        free(rpc->gss3_host);
        rpc_gss3_free_privileges(rpc);
        if (rpc->gss3_inner_auth) {
                krb5_free_auth_data(rpc->gss3_inner_auth);
        }
        free(rpc->gss3_inner_handle);
#endif /* HAVE_LIBKRB5 */
	free(rpc->server);
	free(rpc);
}

/* An AUTH_SYS snapshot survives applications changing uid/gid between calls. */
int rpc_nfs40_save_renew_auth(struct rpc_context *rpc)
{
	struct AUTH *saved;

#ifdef HAVE_LIBKRB5
	/* GSS credentials are generated per PDU from the RPC context. */
	if (rpc->sec != RPC_SEC_UNDEFINED) {
		if (rpc->nfs40_renew_auth) {
			auth_destroy(rpc->nfs40_renew_auth);
			rpc->nfs40_renew_auth = NULL;
		}
		return 0;
	}
#endif
	if (rpc->auth == NULL) {
		rpc_set_error(rpc, "No RPC authentication for NFSv4.0 lease renewal");
		return -EINVAL;
	}
	saved = calloc(1, sizeof(*saved));
	if (saved == NULL) {
		return -ENOMEM;
	}
	saved->ah_cred = rpc->auth->ah_cred;
	saved->ah_verf = rpc->auth->ah_verf;
	saved->ah_cred.oa_base = NULL;
	saved->ah_verf.oa_base = NULL;
	if (rpc->auth->ah_cred.oa_length) {
		saved->ah_cred.oa_base = malloc(rpc->auth->ah_cred.oa_length);
		if (saved->ah_cred.oa_base == NULL) {
			auth_destroy(saved);
			return -ENOMEM;
		}
		memcpy(saved->ah_cred.oa_base, rpc->auth->ah_cred.oa_base,
		       rpc->auth->ah_cred.oa_length);
	}
	if (rpc->auth->ah_verf.oa_length) {
		saved->ah_verf.oa_base = malloc(rpc->auth->ah_verf.oa_length);
		if (saved->ah_verf.oa_base == NULL) {
			auth_destroy(saved);
			return -ENOMEM;
		}
		memcpy(saved->ah_verf.oa_base, rpc->auth->ah_verf.oa_base,
		       rpc->auth->ah_verf.oa_length);
	}
	if (rpc->nfs40_renew_auth) {
		auth_destroy(rpc->nfs40_renew_auth);
	}
	rpc->nfs40_renew_auth = saved;
	return 0;
}

void rpc_set_mountport(struct rpc_context *rpc, int port)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	rpc->mountport = port;
}

int rpc_get_mountport(struct rpc_context *rpc)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	return rpc->mountport;
}

void rpc_set_poll_timeout(struct rpc_context *rpc, int poll_timeout)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	rpc->poll_timeout = poll_timeout;
}

int rpc_get_poll_timeout(struct rpc_context *rpc)
{
#ifdef HAVE_NFS4_2
	int session_delay;
#endif
	int delay, renew_delay;

	assert(rpc->magic == RPC_CONTEXT_MAGIC);
	delay = rpc->poll_timeout;
        if (rpc->reconnect_due) {
                uint64_t now = rpc_current_time();
                int retry_delay = rpc->reconnect_due > now ?
                        (int)(rpc->reconnect_due - now) : 0;
                return delay < 0 || retry_delay < delay ? retry_delay : delay;
        }

#ifdef HAVE_NFS4_2
	session_delay = nfs4_next_delay_msecs(rpc);
	if (session_delay >= 0 && (delay < 0 || session_delay < delay)) {
		delay = session_delay;
	}
#endif /* HAVE_NFS4_2 */

	renew_delay = rpc_nfs40_renew_delay(rpc);
	if (renew_delay >= 0 && (delay < 0 || renew_delay < delay)) {
		delay = renew_delay;
	}
	return delay;
}

void rpc_set_timeout(struct rpc_context *rpc, int timeout_msecs)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	rpc->timeout = timeout_msecs;
}

int rpc_get_timeout(struct rpc_context *rpc)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	return rpc->timeout;
}

int rpc_register_service(struct rpc_context *rpc, int program, int version,
                         struct service_proc *procs, int num_procs)
{
        struct rpc_endpoint *endpoint;

        assert(rpc->magic == RPC_CONTEXT_MAGIC);

        if (!rpc->is_server_context) {
		rpc_set_error(rpc, "Not a server context.");
                return -1;
        }

        endpoint = malloc(sizeof(*endpoint));
        if (endpoint == NULL) {
		rpc_set_error(rpc, "Out of memory: Failed to allocate endpoint "
                              "structure");
                return -1;
        }

        endpoint->program = program;
        endpoint->version = version;
        endpoint->procs = procs;
        endpoint->num_procs = num_procs;
        endpoint->next = rpc->endpoints;
        rpc->endpoints = endpoint;

        return 0;
}

void rpc_free_iovector(struct rpc_context *rpc, struct rpc_io_vectors *v)
{
        int i;

        assert(v->niov <= v->iov_capacity);

        for (i = 0; i < v->niov; i++) {
                if (v->iov[i].free) {
                        v->iov[i].free(v->iov[i].buf);
                }
        }
        v->niov = 0;

        if (v->iov != v->fast_iov) {
                assert(v->iov_capacity > RPC_FAST_VECTORS &&
                       v->iov_capacity <= RPC_MAX_VECTORS);
                free(v->iov);
        } else {
                assert(v->iov_capacity == RPC_FAST_VECTORS);
        }
}

int rpc_add_iovector(struct rpc_context *rpc, struct rpc_io_vectors *v,
                      char *buf, int len, void (*free)(void *))
{
        if (v->niov >= v->iov_capacity) {
                rpc_set_error(rpc, "Too many io vectors");
                return -1;
        }

        v->iov[v->niov].buf = buf;
        v->iov[v->niov].len = len;
        v->iov[v->niov].free = free;
        v->niov++;

        return 0;
}

/* krb5i and krb5p sign or wrap the marshalled buffer, so payload can not be zero-copy */
int rpc_sec_covers_payload(struct rpc_context *rpc)
{
#ifdef HAVE_LIBKRB5
        return rpc->sec == RPC_SEC_KRB5I || rpc->sec == RPC_SEC_KRB5P;
#else
        (void)rpc;
        return 0;
#endif /* HAVE_LIBKRB5 */
}

/* Marshal iov[] as one opaque<>, length and XDR padding included */
int rpc_zdr_put_payload(ZDR *zdr, const struct iovec *iov, int iovcnt,
                        uint32_t len)
{
        int i;

        if (!zdr_u_int(zdr, &len) ||
            (uint32_t)(zdr->size - zdr->pos) < ((len + 3) & ~3U)) {
                return -1;
        }
        for (i = 0; i < iovcnt; i++) {
                memcpy(&zdr->buf[zdr->pos], iov[i].iov_base, iov[i].iov_len);
                zdr->pos += iov[i].iov_len;
        }
        while (zdr->pos & 3) {
                zdr->buf[zdr->pos++] = 0;
        }
        return 0;
}

/*
 * Advance the cursor by len bytes.
 * This must be called after reading len bytes into the cursor, so that the
 * subsequent data can be correctly read into iov[].
 */
void rpc_advance_cursor(struct rpc_context *rpc, struct rpc_iovec_cursor *v,
			size_t len)
{
	while (len) {
		assert(v->iovcnt > 0);
		assert(v->remaining_size >= v->iov[0].iov_len);

		if (v->iov[0].iov_len > len) {
			v->iov[0].iov_base = ((uint8_t*) v->iov[0].iov_base) + len;
			v->iov[0].iov_len -= len;
			v->remaining_size -= len;
			break;
		} else {
			len -= v->iov[0].iov_len;
			v->remaining_size -= v->iov[0].iov_len;
			/* Exhausted this iovec completely */
			v->iov++;
			v->iovcnt--;
		}
	}

        /* remaining_size can only be 0 when iovcnt is 0 and v.v. */
	assert((v->iovcnt == 0) == (v->remaining_size == 0));
        assert(v->iovcnt <= v->iovcnt_ref);
        assert(v->iov >= v->base);
        assert(v->iov <= v->iov_ref);
        assert(v->iov_ref == (v->base + v->iovcnt_ref));
}

/*
 * Reduce the size of rpc_iovec_cursor to match new_len if the current size is
 * greater than new_len. If remaining_size <= new_len, then this is a no-op.
 */
void rpc_shrink_cursor(struct rpc_context *rpc, struct rpc_iovec_cursor *v,
                       size_t new_len)
{
        int i;
        size_t num_done = 0;

        if (v->remaining_size <= new_len) {
                return;
        }

        for (i = 0; i < v->iovcnt && num_done < new_len; i++) {
                if (v->iov[i].iov_len <= (new_len - num_done)) {
                        num_done += v->iov[i].iov_len;
                        continue;
                }

                v->iov[i].iov_len = (new_len - num_done);
                num_done = new_len;
        }

        v->iovcnt = i;
        v->remaining_size = new_len;

        /* remaining_size can only be 0 when iovcnt is 0 and v.v. */
	assert((v->iovcnt == 0) == (v->remaining_size == 0));
        assert(v->iovcnt <= v->iovcnt_ref);
        assert(v->iov >= v->base);
        assert(v->iov <= v->iov_ref);
        assert(v->iov_ref == (v->base + v->iovcnt_ref));
}

/*
 * memcpy data into the cursor at the current position and advance the cursor
 * to be ready for subsequent data.
 */
void rpc_memcpy_cursor(struct rpc_context *rpc, struct rpc_iovec_cursor *v,
		       const void *src, size_t len)
{
	while (len) {
		assert(v->iovcnt > 0);

		if (v->iov[0].iov_len > len) {
			memcpy(v->iov[0].iov_base, src, len);
			v->iov[0].iov_base = ((uint8_t*) v->iov[0].iov_base) + len;
			v->iov[0].iov_len -= len;
			v->remaining_size -= len;
			break;
		} else {
			memcpy(v->iov[0].iov_base, src, v->iov[0].iov_len);
			len -= v->iov[0].iov_len;
			src = ((uint8_t *) src) + v->iov[0].iov_len;
			v->remaining_size -= v->iov[0].iov_len;
			/* Exhausted this iovec completely */
			v->iov++;
			v->iovcnt--;
		}
	}

        /* remaining_size can only be 0 when iovcnt is 0 and v.v. */
	assert((v->iovcnt == 0) == (v->remaining_size == 0));
        assert(v->iovcnt <= v->iovcnt_ref);
        assert(v->iov >= v->base);
        assert(v->iov <= v->iov_ref);
        assert(v->iov_ref == (v->base + v->iovcnt_ref));
}

void rpc_reset_cursor(struct rpc_context *rpc, struct rpc_iovec_cursor *v)
{
        int i;

        if (!v->base) {
                return;
        }

        assert(v->iovcnt <= v->iovcnt_ref);
        assert(v->iov >= v->base);
        assert(v->iov <= v->iov_ref);
        assert(v->iov_ref == (v->base + v->iovcnt_ref));

        v->iovcnt = v->iovcnt_ref;
        v->iov = v->base;

        v->remaining_size = 0;
        for (i = 0; i < v->iovcnt_ref; i++) {
                v->iov[i] = v->iov_ref[i];
                v->remaining_size += v->iov[i].iov_len;
        }
}

void rpc_free_cursor(struct rpc_context *rpc, struct rpc_iovec_cursor *v)
{
	free(v->base);
}
