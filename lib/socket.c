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

#ifdef __linux__
#define _GNU_SOURCE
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

/* Platforms where dup2() cannot target a socket. Ports may define it too. */
#if !defined(LIBNFS_NO_SOCKET_DUP2) && \
    (defined(WIN32) || defined(PS3_PPU) || defined(PS2_EE))
#define LIBNFS_NO_SOCKET_DUP2
#endif

#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif

#ifdef HAVE_POLL_H
#include <poll.h>
#endif

#if defined(HAVE_SYS_UIO_H) || (defined(__APPLE__) && defined(__MACH__))
#include <sys/uio.h>
#endif

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#ifdef HAVE_SYS_IOCTL_H
#include <sys/ioctl.h>
#endif

#ifdef HAVE_SYS_SOCKET_H
#include <sys/socket.h>
#endif

#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif

#ifdef HAVE_NETINET_TCP_H
#include <netinet/tcp.h>
#endif

#ifdef HAVE_NETDB_H
#include <netdb.h>
#endif

#ifdef HAVE_SYS_FILIO_H
#include <sys/filio.h>
#endif

#ifdef HAVE_SYS_SOCKIO_H
#include <sys/sockio.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <fcntl.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <limits.h>
#include <sys/types.h>
#include "libnfs-zdr.h"
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-private.h"
#include "slist.h"

#ifdef WIN32
//has to be included after stdlib!!
#include "win32_errnowrapper.h"
#endif

#ifndef MSG_NOSIGNAL
#if (defined(__APPLE__) && defined(__MACH__)) || defined(PS2_EE)
#define MSG_NOSIGNAL 0
#endif
#endif

static int
rpc_reconnect_requeue(struct rpc_context *rpc);

static int
rpc_set_sockaddr(struct rpc_context *rpc, const char *server, int port);

static void reconnect_cb(struct rpc_context *, int, void *, void *);
static int rpc_reconnect_failed(struct rpc_context *, int);

#ifdef HAVE_NFS4_2
static void
rpc_nfs4_rebind_session(struct rpc_context *rpc);
#endif /* HAVE_NFS4_2 */

/*
 * How hard rpc_set_sockaddr() tries when the resolver reports a transient
 * failure. This runs on the caller's event loop thread, so keep it short.
 */
#define RESOLVE_RETRIES      3
#define RESOLVE_RETRY_NSECS  (100 * 1000 * 1000)

static int
create_socket(int domain, int type, int protocol)
{
#ifdef SOCK_CLOEXEC
#ifdef __linux__
    /* Linux-specific extension (since 2.6.27): set the
	   close-on-exec flag on all sockets to avoid leaking file
	   descriptors to child processes */
	int fd = socket(domain, type|SOCK_CLOEXEC, protocol);
	if (fd >= 0 || errno != EINVAL) {
                if (type == SOCK_DGRAM) {
                        int opt;
                        if (domain == AF_INET) {
                                opt = 1;
                                setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &opt, sizeof(opt));
                        } else {
                                opt = 1;
                                setsockopt(fd, IPPROTO_IPV6, IPV6_PKTINFO, &opt, sizeof(opt));
                        }
                }
		return fd;
        }
#endif
#endif

	return socket(domain, type, protocol);
}

static int
set_nonblocking(int fd)
{
	int v = 0;
#if defined(WIN32)
	u_long nonblocking=1;
	v = ioctl(fd, FIONBIO, &nonblocking);
#else
	v = fcntl(fd, F_GETFL, 0);
	v = fcntl(fd, F_SETFL, v | O_NONBLOCK);
#endif
	return v;
}

static void
set_nolinger(int fd)
{
#if !defined(PS2_EE)        
	struct linger lng;
	lng.l_onoff = 1;
	lng.l_linger = 0;
	setsockopt(fd, SOL_SOCKET, SO_LINGER, (char *)&lng, sizeof(lng));
#endif
}

static int
set_bind_device(int fd, char *ifname)
{
	int rc = 0;

#ifdef HAVE_SO_BINDTODEVICE
	if (*ifname) {
		rc = setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname,
                                strlen(ifname));
	}

#endif
	return rc;
}

#ifdef HAVE_NETINET_TCP_H
static int
set_tcp_sockopt(int sockfd, int optname, int value)
{
	int level;

	#if defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__sun) || (defined(__APPLE__) && defined(__MACH__))
	struct protoent *buf;

	if ((buf = getprotobyname("tcp")) != NULL)
		level = buf->p_proto;
	else
		return -1;
	#else
		level = SOL_TCP;
	#endif

	return setsockopt(sockfd, level, optname, (char *)&value,
                          sizeof(value));
}

static int
set_keepalive(struct rpc_context *rpc, int sockfd)
{
#ifdef SO_KEEPALIVE
	const int enable_keepalive = 1;

	if (setsockopt(sockfd, SOL_SOCKET, SO_KEEPALIVE,
		       &enable_keepalive, sizeof(enable_keepalive)) != 0) {
		RPC_LOG(rpc, 2, "setsockopt(SO_KEEPALIVE) failed: %s", strerror(errno));
		return -1;
	}
#endif

	/*
	 * Following code uses Linux specific socket options to change keepalive
	 * settings for the socket.
	 *
	 * TODO: Add for non-Linux clients.
	 */

#if defined(TCP_KEEPIDLE)
	{
		/* First keepalive probe after 60 secs of inactivity */
		const int keepidle_secs = 60;

		if (set_tcp_sockopt(sockfd, TCP_KEEPIDLE, keepidle_secs) != 0) {
			RPC_LOG(rpc, 2, "setsockopt(TCP_KEEPIDLE) failed: %s", strerror(errno));
			return -1;
		}
	}
#endif

#if defined(TCP_KEEPINTVL)
	{
		/* Send keepalive probe every 60 secs */
		const int keepinterval_secs = 60;

		if (set_tcp_sockopt(sockfd, TCP_KEEPINTVL, keepinterval_secs) != 0) {
			RPC_LOG(rpc, 2, "setsockopt(TCP_KEEPINTVL) failed: %s", strerror(errno));
			return -1;
		}
	}
#endif

#if defined(TCP_KEEPCNT)
	{
		/* Terminate connection after 3 failed keepalives */
		const int keepcnt = 3;

		if (set_tcp_sockopt(sockfd, TCP_KEEPCNT, keepcnt) != 0) {
			RPC_LOG(rpc, 2, "setsockopt(TCP_KEEPCNT) failed: %s", strerror(errno));
			return -1;
		}
	}
#endif

	return 0;
}
#endif /* HAVE_NETINET_TCP_H */

int
rpc_get_fd(struct rpc_context *rpc)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

#ifdef LIBNFS_NO_SOCKET_DUP2
	if (rpc->reconnect_due)
		return -1;
#else
	if (rpc->reconnect_due && rpc->no_dup2)
		return -1;
#endif
	if (rpc->old_fd) {
		return rpc->old_fd;
	}

	return rpc->fd;
}

int
rpc_get_evfd(struct rpc_context *rpc)
{
        return rpc->evfd;
}

void
rpc_wakeup_service_thread(struct rpc_context *rpc)
{
#ifdef LIBNFS_EVENTFD_WAKEUP
        uint64_t val = 1;
        ssize_t cnt;

        if (rpc->evfd == -1) {
                return;
        }

        cnt = write(rpc->evfd, &val, sizeof(val));
        if (cnt != (ssize_t)sizeof(val)) {
                /*
                 * Losing a wakeup only costs us up to rpc->poll_timeout of
                 * latency, so log it and carry on rather than failing the
                 * caller, who is usually mid-enqueue and holding rpc_mutex.
                 */
                RPC_LOG(rpc, 2, "Failed to signal service thread on evfd %d: %s",
                        rpc->evfd, strerror(errno));
        }
#else
        /*
         * No wakeup fd on this build, so nothing to poke and no reference to
         * write(), which MSVC does not declare.
         */
        (void)rpc;
#endif
}

/*
 * Does rpc->outqueue have one or more PDUs waiting to be sent out?
 * Takes rpc_mutex, so it must not be called with the mutex already held.
 */
static bool_t
rpc_outqueue_present(struct rpc_context *rpc)
{
        bool_t present;

#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */

        present = (rpc->outqueue.head != NULL);
        assert(present == (rpc->stats.outqueue_len != 0));

#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */

        return present;
}

#ifdef HAVE_NFS4_2
/*
 * Is the pdu at the head of the send queue one that cannot go out yet because
 * the session has no free slot? The queue is walked by the service thread, so
 * the head has to be read under the same lock rpc_outqueue_present() uses
 * rather than dereferenced on its own.
 */
static bool_t
rpc_outqueue_head_waits_for_slot(struct rpc_context *rpc)
{
        bool_t waiting;

#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */
        waiting = rpc->outqueue.head != NULL &&
                rpc->outqueue.head->nfs4_needs_slot &&
                !rpc->outqueue.head->nfs4_slot_held;
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */

        /*
         * The slot table has its own lock, taken after rpc_mutex is dropped
         * so that the two are never held at once.
         */
        return waiting && !nfs4_session_has_free_slot(rpc);
}
#endif /* HAVE_NFS4_2 */

int
rpc_which_events(struct rpc_context *rpc)
{
	int events;

	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	if (rpc->reconnect_due) {
		return 0;
	}
	/* Sends never wait for POLLOUT, everything arrives on the epoll fd */
	if (rpc_is_rdma(rpc)) {
		return POLLIN;
	}
	events = rpc->is_connected ? POLLIN : POLLOUT;

	if (rpc->is_udp != 0) {
		/* for udp sockets we only wait for pollin */
		return POLLIN;
	}

	if (rpc_outqueue_present(rpc)) {
		events |= POLLOUT;
	}

#ifdef HAVE_NFS4_2
	/*
	 * An NFSv4.2 COMPOUND cannot go out until a session slot frees up, and
	 * a slot only frees when a reply arrives. Asking for POLLOUT while the
	 * slot table is full would just spin, since the socket is writable and
	 * we would decline to write, so wait on POLLIN alone until then.
	 *
	 * This looks at the head of the queue only, and only at whether that
	 * one pdu carries a SEQUENCE. An NFSv4.0 or NFSv3 pdu never does, so
	 * nothing here can throttle them.
	 */
	if ((events & POLLOUT) && rpc_outqueue_head_waits_for_slot(rpc)) {
		events &= ~POLLOUT;
	}
#endif /* HAVE_NFS4_2 */

	return events;
}

void
rpc_disable_socket(struct rpc_context *rpc, int val)
{
        rpc->socket_disabled = val;
}

/* Head of outqueue fully sent, move it to waitpdu. Returns 1 if it was freed. */
int
rpc_outqueue_sent(struct rpc_context *rpc, struct rpc_pdu *pdu)
{
        unsigned int hash;

        assert(rpc->outqueue.head == pdu);

        pdu->out.num_done = pdu->out.total_size;
#ifdef HAVE_NFS4_2
        pdu->nfs4_slot_sent = 1;
#endif /* HAVE_NFS4_2 */

        rpc->outqueue.head = pdu->next;
        if (rpc->outqueue.head == NULL)
                rpc->outqueue.tail = NULL;

        /*
         * We just dequeued the last high priority pdu,
         * the high priority run is now empty.
         */
        if (rpc->outqueue.tailp == pdu)
                rpc->outqueue.tailp = NULL;

        assert(rpc->stats.outqueue_len > 0);
        rpc->stats.outqueue_len--;

        /* RPC sent, original or retransmit */
        INC_STATS(rpc, num_req_sent);

#ifdef HAVE_CLOCK_GETTIME
        /*
         * Now this RPC is completely written over the socket.
         * Note current wallclock time as the dispatch time.
         */
        pdu->dispatch_usecs = rpc_wallclock_time();
#endif

        if (pdu->discard_after_sending) {
                rpc_free_pdu(rpc, pdu);
                return 1;
        }

        hash = rpc_hash_xid(rpc, pdu->xid);
        rpc_enqueue(&rpc->waitpdu[hash], pdu);
        rpc->waitpdu_len++;

        pdu->pdu_stats.send_timestamp = rpc_current_time_us();
        if (rpc->stats_cb) {
                rpc->stats_cb(rpc, &pdu->pdu_stats, rpc->stats_private_data);
        }
        return 0;
}

int
rpc_write_to_socket(struct rpc_context *rpc)
{
        struct rpc_pdu *pdu;
        struct iovec fast_iov[RPC_FAST_VECTORS];
        struct iovec *iov = fast_iov;
        int iovcnt = RPC_FAST_VECTORS;
        int ret = 0;

        assert(rpc->magic == RPC_CONTEXT_MAGIC);
        if (rpc->socket_disabled) {
                return 0;
        }
#ifdef HAVE_RDMA
        if (rpc->is_rdma) {
                return rpc_rdma_write(rpc);
        }
#endif /* HAVE_RDMA */
	if (rpc->fd == -1) {
		rpc_set_error(rpc, "trying to write but not connected");
		return -1;
	}
#ifdef HAVE_TLS
	/* The AUTH_TLS probe is written by rpc_queue_pdu2(), not from here. */
	if (rpc->use_tls &&
	    rpc->tls_context.state != TLS_HANDSHAKE_COMPLETED) {
		return 0;
	}
#endif /* HAVE_TLS */

#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */

        /* Write several pdus at once */
        while ((rpc->max_waitpdu_len == 0 ||
                rpc->max_waitpdu_len > rpc->waitpdu_len) &&
               (pdu = rpc->outqueue.head) != NULL) {
                int niov = 0;
                uint32_t num_pdus = 0;
                char *last_buf = NULL;
                ssize_t count;

                assert(pdu->out.niov <= pdu->out.iov_capacity);
                assert(pdu->out.iov_capacity <= RPC_MAX_VECTORS);

                if (pdu->out.niov > iovcnt && iovcnt != RPC_MAX_VECTORS) {
                        assert(iov == fast_iov);
                        iov = (struct iovec *) calloc(RPC_MAX_VECTORS,
                                                      sizeof(struct iovec));
                        /*
                         * If allocation fails, continue with smaller iov.
                         * It'll require more writev() calls to send out one
                         * pdu, but it'll work.
                         */
                        if (iov != NULL) {
                            iovcnt = RPC_MAX_VECTORS;
                        } else {
                            iov = fast_iov;
                            iovcnt = RPC_FAST_VECTORS;
                        }
                }

                do {
                        size_t num_done = pdu->out.num_done;
                        int pdu_niov = pdu->out.niov;
                        int i;

                        /* Fully sent PDU should not be sitting in outqueue */
                        assert(num_done < pdu->out.total_size);

#ifdef HAVE_NFS4_2
                        /*
                         * An NFSv4.2 COMPOUND claims its session slot here,
                         * as it is about to be written, rather than when it
                         * was built. That is what lets an application queue
                         * up as many requests as it likes while only as many
                         * as the session has slots are in flight. When no
                         * slot is free we stop building this batch and leave
                         * the rest queued; a reply will free one and
                         * rpc_which_events() asks for POLLOUT again.
                         *
                         * Only a pdu carrying a SEQUENCE gets here, so an
                         * NFSv4.0 or NFSv3 pdu is never held back.
                         */
                        if (pdu->nfs4_needs_slot && !pdu->nfs4_slot_held &&
                            nfs4_pdu_take_slot(rpc, pdu) < 0) {
                                break;
                        }
#endif /* HAVE_NFS4_2 */

                        for (i = 0; i < pdu_niov; i++) {
                                char *buf = pdu->out.iov[i].buf;
                                size_t len = pdu->out.iov[i].len;
                                if (num_done >= len) {
                                        num_done -= len;
                                        continue;
                                }
                                buf += num_done;
                                len -= num_done;
                                num_done = 0;

                                /* Concatenate continous blocks */
                                if (last_buf != buf) {
                                        iov[niov].iov_base = buf;
                                        iov[niov].iov_len = len;
                                        niov++;
                                        if (niov >= iovcnt)
                                                break;
                                        last_buf = (buf + len);
                                } else {
                                        iov[niov - 1].iov_len += len;
                                        last_buf += len;
                                }
                        }

                        num_pdus++;
                        pdu = pdu->next;
                } while ((rpc->max_waitpdu_len == 0 ||
                          rpc->max_waitpdu_len > (rpc->waitpdu_len + num_pdus)) &&
                         pdu != NULL && niov < iovcnt);

#ifdef HAVE_NFS4_2
                /*
                 * The head of the queue is waiting for a session slot, so
                 * there is nothing to write yet. rpc_which_events() will stop
                 * asking for POLLOUT until a reply frees one.
                 */
                if (niov == 0) {
                        ret = 0;
                        goto finished;
                }
#endif /* HAVE_NFS4_2 */

                /*
                 * We must never be doing 0-byte writes as those can get into
                 * infinite loop.
                 */
                assert(niov > 0);

                count = writev(rpc->fd, iov, niov);
                if (count == -1) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                                /*
                                 * The socket send buffer is full. Close out
                                 * the current run of bytes written, we will
                                 * not write again until poll() reports
                                 * POLLOUT.
                                 *
                                 * Only a run that actually wrote something is
                                 * a sample. Once the buffer is full every
                                 * further attempt returns EAGAIN having
                                 * written nothing, and counting those empty
                                 * runs would drag the average to zero.
                                 */
                                if (rpc->stats.last_write_bytes_before_eagain) {
                                        rpc->stats.tot_write_bytes_before_eagain +=
                                                rpc->stats.last_write_bytes_before_eagain;
                                        rpc->stats.last_write_bytes_before_eagain = 0;
                                        INC_STATS(rpc, num_write_eagain);
                                }

                                ret = 0;
                                goto finished;
                        }
                        rpc_set_error_locked(rpc, "Error when writing to "
					     "socket :%d %s", errno,
					     rpc_get_error(rpc));
                        ret = -1;
                        goto finished;
                }

                rpc->stats.last_write_bytes_before_eagain += count;

                /* Check how many pdu we completed */
                while (count > 0 && (pdu = rpc->outqueue.head) != NULL) {
                        size_t remaining = (pdu->out.total_size - pdu->out.num_done);
                        if (remaining <= count) {
                                count -= remaining;

                                if (rpc_outqueue_sent(rpc, pdu)) {
                                        ret = 0;
                                        goto finished;
                                }
                        } else {
                                pdu->out.num_done += count;
#ifdef HAVE_NFS4_2
                                pdu->nfs4_slot_sent = 1;
#endif /* HAVE_NFS4_2 */
                                break;
                        }
                }
	}

 finished:
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */

        /* Free iov if dynamically allocated */
        if (iov != fast_iov) {
                assert(iovcnt > RPC_FAST_VECTORS);
                free(iov);
        }

	return ret;
}

/*
 * With a back channel the server sends CALLs on our connection, with xids of
 * its own choosing, so the message type has to be read before the xid can be
 * matched against our requests.
 */
static int rpc_may_get_calls(struct rpc_context *rpc)
{
#ifdef HAVE_NFS4_2
        return !rpc->is_server_context && rpc->nfs4_cb_fn != NULL;
#else
        (void)rpc;
        return 0;
#endif
}

static int adjust_inbuf(struct rpc_context *rpc, uint32_t pdu_size)
{
        char *buf;

        if (rpc->inbuf_size < pdu_size) {
                /*
                 * Bound on what a server can make us allocate. This tracks
                 * the inbound record limit rather than NFS_MAX_XFER_SIZE,
                 * which covers outbound WRITE payloads too and is far larger.
                 */
                if (pdu_size > MAX_FRAGMENT_SIZE + 4096) {
                        rpc_set_error(rpc, "Incoming PDU exceeds limit of %d "
                                      "bytes.", MAX_FRAGMENT_SIZE + 4096);
                        return -1;
                }
                buf = realloc(rpc->inbuf, pdu_size);
                if (buf == NULL) {
                        rpc_set_error(rpc, "Failed to allocate buffer of %d "
                                      "bytes for pdu, errno:%d. Closing "
                                      "socket.", (int)pdu_size, errno);
                        return -1;
                }
                rpc->inbuf_size = pdu_size;
                rpc->inbuf = buf;
        }
        return 0;
}

static char *rpc_reassemble_pdu(struct rpc_context *rpc, uint32_t *pdu_size)
{
        struct rpc_fragment *fragment;
 	char *reasbuf = NULL, *ptr;
        uint32_t size;

        size = rpc->inpos;
        for (fragment = rpc->fragments; fragment; fragment = fragment->next) {
                size += fragment->size;
                if (size < fragment->size) {
                        rpc_set_error(rpc, "Fragments too large");
                        rpc_free_all_fragments(rpc);
                        return NULL;
                }
        }

        reasbuf = malloc(size);
        if (reasbuf == NULL) {
                rpc_set_error(rpc, "Failed to reassemble PDU");
                rpc_free_all_fragments(rpc);
                return NULL;
        }
        ptr = reasbuf;
        for (fragment = rpc->fragments; fragment; fragment = fragment->next) {
                memcpy(ptr, fragment->data, fragment->size);
                ptr += fragment->size;
        }
        memcpy(ptr, rpc->inbuf, rpc->inpos);

        *pdu_size = size;
        return reasbuf;
}

void rpc_finished_pdu(struct rpc_context *rpc)
{
        if (rpc->pdu && rpc->pdu->free_pdu) {
                /*
                 * For zero-copy read, this is where we call the user callback.
                 */
                if (rpc->pdu->zero_copy_error) {
                        rpc->pdu->cb(rpc, RPC_STATUS_ERROR,
                                     (void *)rpc->pdu->zero_copy_error,
                                     rpc->pdu->private_data);
                } else {
                        rpc->pdu->cb(rpc, RPC_STATUS_SUCCESS, rpc->pdu->zdr_decode_buf, rpc->pdu->private_data);
                }
        }
        if (rpc->pdu && rpc->pdu->free_zdr) {
                zdr_destroy(&rpc->pdu->zdr);
        }
        rpc->state = READ_RM;
        rpc->inpos  = 0;
        if (rpc->pdu) {
#ifdef HAVE_NFS4_2
                if (rpc->pdu->nfs4_delay_until) {
                        nfs4_defer_pdu(rpc, rpc->pdu);
                        rpc->pdu = NULL;
                        return;
                }
#endif
                /*
                 * A broadcast PDU stays in waitpdu so that replies from
                 * other servers can still be matched against it, but this
                 * pointer tracks the PDU currently being processed and must
                 * always be cleared. Leaving it set made destroy free a
                 * completed unicast PDU twice (callback included) and made
                 * it free a broadcast PDU that was still linked in waitpdu.
                 */
                if (rpc->is_udp == 0 || rpc->is_broadcast == 0) {
                        rpc_free_pdu(rpc, rpc->pdu);
                }
                rpc->pdu = NULL;
        }
}

/*
 * ZeroCopyReadPreamble. The maximum amount of head data we read for a PDU
 * assuming that all onc-rpc and protocol layer headers will fit inside this
 * preamble and that all the remaining data will be READ3/4 payload.
 */
#define ZCRP 1024

#define MAX_UDP_SIZE 65536
/*
 * A zero-copy READ reply that arrives in a single UDP datagram has its
 * payload in the datagram itself rather than following on the stream. Copy
 * it into the caller's vectors here while the datagram is still alive, the
 * same way READ_PAYLOAD does for TCP.
 */
static void
rpc_udp_copy_zero_copy(struct rpc_context *rpc, char *buf, uint32_t buf_size)
{
        struct rpc_pdu *pdu = rpc->pdu;
        uint32_t pos;
        int count;

        if (pdu == NULL || !pdu->free_zdr) {
                return;
        }

        if (rpc->program == NFS_PROGRAM && rpc->version == NFS_V3) {
                const READ3res *res = (const READ3res *)(void *)pdu->zdr_decode_buf;
                if (res->status != NFS3_OK) {
                        return;
                }
        }
        if (rpc->program == NFS4_PROGRAM && rpc->version == NFS_V4) {
                const COMPOUND4res *res = (const COMPOUND4res *)(void *)pdu->zdr_decode_buf;
                if (res->status != NFS4_OK) {
                        return;
                }
        }

        if (!zdr_uint32_t(&pdu->zdr, &pdu->read_count)) {
                pdu->zero_copy_error = "Failed to decode READ result length";
                return;
        }

        pos = zdr_getpos(&pdu->zdr);
        count = pos <= buf_size ? (int)(buf_size - pos) : 0;
        if (pdu->read_count > pdu->requested_read_count) {
                pdu->read_count = pdu->requested_read_count;
        }
        if ((uint32_t)count > pdu->read_count) {
                count = pdu->read_count;
        }
        if (pdu->in.remaining_size > pdu->read_count) {
                rpc_shrink_cursor(rpc, &pdu->in, pdu->read_count);
                assert(pdu->in.remaining_size == pdu->read_count);
        }
        if (pdu->in.remaining_size < (size_t)count) {
                count = pdu->in.remaining_size;
        }
        if ((uint32_t)count < pdu->read_count) {
                pdu->zero_copy_error = "READ reply is shorter than its declared data length";
                return;
        }
        rpc_memcpy_cursor(rpc, &pdu->in, &buf[pos], count);
}

static int
rpc_read_from_socket(struct rpc_context *rpc)
{
	ssize_t count;
        int pos;
        uint32_t inbuf_size, prefetch;
        int saved_fd = rpc->fd;
        int saved_is_connected = rpc->is_connected;

	assert(rpc->magic == RPC_CONTEXT_MAGIC);
        if (rpc->socket_disabled) {
                return 0;
        }
	if (rpc->is_udp) {
		socklen_t socklen = sizeof(rpc->udp_src);
                char *buf = NULL;

		buf = malloc(MAX_UDP_SIZE);
		if (buf == NULL) {
			rpc_set_error(rpc, "Failed to malloc buffer for "
                                      "recvfrom");
			return -1;
		}
#ifdef __linux__
                struct sockaddr_in *sin;
                struct sockaddr_in6 *sin6;
                char cmbuf[0x100];
                struct iovec iov = { buf, MAX_UDP_SIZE };
                struct msghdr mh = {
                        .msg_iov = &iov,
                        .msg_iovlen = 1,
                        .msg_name = &rpc->udp_src,
                        .msg_namelen = socklen,
                        .msg_control = cmbuf,
                        .msg_controllen = sizeof(cmbuf),
                };
                count = recvmsg(rpc->fd, &mh, 0);
                for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&mh);
                     cmsg != NULL;
                     cmsg = CMSG_NXTHDR(&mh, cmsg)) {
                        /*
                         * IPv6 packet info arrives as IPV6_PKTINFO, which is
                         * a different value from IP_PKTINFO, so testing only
                         * the latter discarded every IPv6 cmsg and left
                         * udp_dst unset for IPv6.
                         */
                        if (cmsg->cmsg_type != IP_PKTINFO &&
                            cmsg->cmsg_type != IPV6_PKTINFO) {
                                continue;
                        }
                        switch (cmsg->cmsg_level) {
                        case IPPROTO_IP:
                                sin = (struct sockaddr_in *)&rpc->udp_dst;
                                sin->sin_family = AF_INET;
                                sin->sin_addr.s_addr = ((struct in_pktinfo *)(void *)CMSG_DATA(cmsg))->ipi_addr.s_addr;
                                break;
                        case IPPROTO_IPV6:
                                sin6 = (struct sockaddr_in6 *)&rpc->udp_dst;
                                sin6->sin6_family = AF_INET6;
                                memcpy(&sin6->sin6_addr.s6_addr[0], &((struct in6_pktinfo *)(void *)CMSG_DATA(cmsg))->ipi6_addr.s6_addr[0], 16);
                                break;
                        }
                        break;
                }
#else /* __linux__ */
		count = recvfrom(rpc->fd, buf, MAX_UDP_SIZE, MSG_DONTWAIT,
                                 (struct sockaddr *)&rpc->udp_src, &socklen);
#endif /* __linux__ */
		if (count == -1) {
			free(buf);
			if (errno == EINTR || errno == EAGAIN) {
				return 0;
			}
			rpc_set_error(rpc, "Failed recvfrom: %s",
                                      strerror(errno));
			return -1;
		}
		/* Too short to hold an xid */
		if (count < 4) {
			free(buf);
			return 0;
		}
		if (!rpc->is_server_context) {
			rpc->rm_xid[0] = count;
			rpc->rm_xid[1] = ntohl(*(uint32_t *)(void *)&buf[0]);
			rpc->pdu = rpc_find_pdu_keep_broadcast(rpc,
                                                              ntohl(*(uint32_t *)(void *)&buf[0]));
			if (rpc->pdu == NULL) {
				rpc_set_error(rpc, "Failed to match incoming PDU/XID."
						" Ignoring PDU");
				free(buf);
				return 0;
			}
		}
		if (rpc->pdu) {
			rpc->pdu->resp_size = count;
		}
		if (rpc_process_pdu(rpc, buf, count) != 0) {
			rpc_set_error(rpc, "Invalid/garbage pdu received from "
                                      "server. Ignoring PDU");
			free(buf);
			return -1;
		}
		if (rpc->pdu) {
			rpc_udp_copy_zero_copy(rpc, buf, (uint32_t)count);
			rpc_finished_pdu(rpc);
		}
		free(buf);
		return 0;
	}

        while (1){
                /*
                 * A reply callback may disconnect the current endpoint and
                 * start a new asynchronous connection. For example, the
                 * portmapper callback replaces the connected portmapper
                 * socket with a mountd socket that is still connecting.
                 * Leave the read loop and let poll() finish that connection
                 * before attempting to read from the replacement socket.
                 */
                if (!rpc->is_server_context && !rpc->is_connected) {
                        return 0;
                }

                if (rpc->inpos == 0) {
                        switch (rpc->state) {
                        case READ_RM:
                                if (rpc->fragments) {
                                        /*
                                         * Continuation fragment of a record we
                                         * are already reassembling. Only the 4
                                         * byte marker follows; the 4 bytes
                                         * after it are payload, not an xid.
                                         * rpc->pdu was resolved from the first
                                         * fragment and must survive.
                                         */
                                        rpc->pdu_size = 4;
                                        rpc->buf = (char *)&rpc->rm_xid[0];
                                        break;
                                }
                                /*
                                 * Read record marker,
                                 * And if this is a cleint context read the next 4 bytes
                                 * i.e. the XID on a client, and the msg_type
                                 * after it if the server may send calls.
                                 */
                                rpc->pdu_size = rpc_may_get_calls(rpc) ? 12 : 8;
                                rpc->buf = (char *)&rpc->rm_xid[0];
                                rpc->pdu = NULL;
                                break;
                        case READ_PAYLOAD:
                                /* the marker read may have prefetched 4 bytes */
                                rpc->inpos = rpc->rm_prefetch;
                                rpc->pdu_size = rpc->rm_xid[0];
                                rpc->buf = rpc->inbuf + rpc->inpos;

                                /*
                                 * If it is a READ pdu, just read part of the data
                                 * to the buffer and read the remainder directly into
                                 * the application iovec. ZCRP is big enough to
                                 * "guarantee" that we get the whole onc-rpc as well
                                 * as the read3res header into the buffer.
                                 * I don't want to have to deal with reading too
                                 * little here and having to increase the limit and
                                 * restart unmarshalling from scratch.
                                 */
                                /* We do not have rpc->pdu for server context */
#ifdef HAVE_LIBKRB5
                                /*
                                 * KRB5I and KRB5P can not use zero-copy
                                 * reads, the whole reply has to be in the
                                 * buffer to verify it or to unwrap it.
                                 */
                                if (rpc->sec == RPC_SEC_UNDEFINED ||
                                    rpc->sec == RPC_SEC_KRB5)
#endif /* HAVE_LIBKRB5 */
                                        if (rpc->pdu && rpc->pdu->in.base &&
                                            !rpc->fragments && rpc->pdu_size > ZCRP) {
                                                rpc->pdu_size = ZCRP;
                                        }
                                break;
                        case READ_UNKNOWN:
                        case READ_FRAGMENT:
                                /* the marker read may have prefetched 4 bytes */
                                rpc->inpos = rpc->rm_prefetch;
                                rpc->pdu_size = rpc->rm_xid[0];
                                rpc->buf = rpc->inbuf + rpc->inpos;
                                assert(rpc->pdu_size <= rpc->inbuf_size);
                                break;
                        case READ_IOVEC:
                                /*
                                 * Set rpc->buf to NULL to convey to the following
                                 * code that data must be read into the vector buffer
                                 * rpc->pdu->in.iov instead.
                                 */
                                rpc->buf = NULL;
                                rpc->pdu_size = rpc->pdu->read_count;
                                break;
                        case READ_PADDING:
                                /* rm_xid[0] is clamped to be the remaining
                                 * amount of data after we have processed
                                 * all payload and all iovecs
                                 */
                                rpc->pdu_size = rpc->rm_xid[0];
                                rpc->buf = rpc->inbuf;
                                break;
                        }
                }

                count = rpc->pdu_size - rpc->inpos;
                /*
                 * When reading padding, clamp this so we do not overwrite
                 * rpc->inbuf/rpc->inbuf_size which we use as the garbage buffer
                 */
                if (rpc->state == READ_PADDING) {
                        rpc->buf = rpc->inbuf;
                        if (count > rpc->inbuf_size) {
                                count = rpc->inbuf_size;
                        }
                }

                if (rpc->buf) {
                        count = recv(rpc->fd, rpc->buf, count, MSG_DONTWAIT);
                } else {
                        assert(rpc->pdu->in.iovcnt > 0);
                        assert(count <= rpc->pdu->in.remaining_size);
                        count = readv(rpc->fd, rpc->pdu->in.iov, rpc->pdu->in.iovcnt);
                }

                if (count < 0) {
                        /*
                         * No more data to read so we can break out of
                         * the loop and return.
                         */
			if (errno == EINTR || errno == EAGAIN) {
				break;
			}
			rpc_set_error(rpc, "Read from socket(%d) failed, errno:%d (%s). "
                                      "Closing socket.", rpc->fd, errno, strerror(errno));
			RPC_LOG(rpc, 2, "Read from socket(%d) failed, errno:%d (%s). "
				"Closing socket.", rpc->fd, errno, strerror(errno));
			return -1;
		}
		if (count == 0) {
			rpc_set_error(rpc, "Remote side closed connection for socket fd %d",
				      rpc->fd);
			RPC_LOG(rpc, 2, "Remote side closed connection for socket fd %d",
				rpc->fd);
			/* remote side has closed the socket. Reconnect. */
			return -1;
		}
		rpc->inpos += count;

		if (rpc->buf) {
			rpc->buf += count;
                } else {
                        rpc_advance_cursor(rpc, &rpc->pdu->in, count);
                }
                
                if (rpc->inpos == rpc->pdu_size) {
                        switch (rpc->state) {
                        case READ_RM:
                                /* We have just read the record marker */
                                rpc->rm_xid[0] = ntohl(rpc->rm_xid[0]);

                                /*
                                 * The top bit marks the last fragment of the
                                 * record. Anything else is a continuation and
                                 * has to be stashed until the record is whole.
                                 */
                                rpc->state = (rpc->rm_xid[0] & 0x80000000) ?
                                        READ_PAYLOAD : READ_FRAGMENT;
                                rpc->rm_xid[0] &= 0x7fffffff;

                                if (rpc->fragments) {
                                        /*
                                         * Continuation fragment. No xid to
                                         * parse, and no minimum size: only the
                                         * first fragment has to be big enough
                                         * to hold one. Reject an empty one
                                         * though, we would read 0 bytes below
                                         * and mistake that for a closed
                                         * connection.
                                         */
                                        if (rpc->rm_xid[0] == 0 ||
                                            rpc->rm_xid[0] > MAX_FRAGMENT_SIZE) {
                                                rpc_set_error(rpc, "Invalid recordmarker size");
                                                return -1;
                                        }
                                        /*
                                         * Bound the record, not just each
                                         * fragment, or a peer can chain
                                         * fragments until we run out of
                                         * memory.
                                         */
                                        if (rpc->rm_xid[0] >
                                            MAX_FRAGMENT_SIZE - rpc->fragments_size) {
                                                rpc_set_error(rpc, "Reassembled record "
                                                              "exceeds limit of %d bytes",
                                                              MAX_FRAGMENT_SIZE);
                                                return -1;
                                        }
                                        if (adjust_inbuf(rpc, rpc->rm_xid[0]) != 0) {
                                                rpc_set_error(rpc, "adjust_inbuf failed "
                                                              "for socket fd %d", rpc->fd);
                                                return -1;
                                        }
                                        rpc->rm_prefetch = 0;
                                        rpc->inpos = 0;
                                        continue;
                                }

                                /* Bytes read past the marker. */
                                prefetch = rpc->pdu_size - 4;
                                if (rpc->rm_xid[0] < (prefetch == 8 ? 12 : 8) ||
                                    rpc->rm_xid[0] > MAX_FRAGMENT_SIZE) {
                                        rpc_set_error(rpc, "Invalid recordmarker size");
                                        return -1;
                                }
                                rpc->reading_call = prefetch == 8 &&
                                        ntohl(rpc->rm_xid[2]) == CALL;

                                /*
                                 * When performing zero-copy read we read just ZCRP bytes
                                 * into rpc->inbuf and read rest of the data directly into
                                 * user provided buffers, so we just need to allocate
                                 * inbuf large enough to hold ZCRP bytes of data, plus 4
                                 * bytes for the XID, i.e., ZCRP+4 bytes.
                                 * RPC fragments are directly read into rpc->inbuf, no
                                 * zero copy, so we need to allocate space equal to the
                                 * fragment size. For non zero-copy reads also we need to
                                 * allocate the entire PDU size.
                                 */
                                inbuf_size = rpc->rm_xid[0];

                                rpc->rm_xid[1] = ntohl(rpc->rm_xid[1]);
                                if (!rpc->is_server_context && !rpc->reading_call) {
                                        rpc->pdu = rpc_find_reply_pdu(rpc, rpc->rm_xid[1]);

#ifdef HAVE_LIBKRB5
                                        if (rpc->sec == RPC_SEC_UNDEFINED ||
                                            rpc->sec == RPC_SEC_KRB5)
#endif /* HAVE_LIBKRB5 */
                                                if (rpc->state != READ_FRAGMENT &&
                                                    !rpc->fragments &&
                                                    rpc->pdu && rpc->pdu->in.base) {
                                                        inbuf_size = ZCRP;
                                                }
                                }

                                if (adjust_inbuf(rpc, inbuf_size) != 0) {
                                        if (!rpc->is_server_context && rpc->pdu) {
                                                #ifdef HAVE_MULTITHREADING
                                                if (rpc->multithreading_enabled) {
                                                        nfs_mt_mutex_lock(&rpc->rpc_mutex);
                                                }
                                                #endif /* HAVE_MULTITHREADING */

                                                /*
                                                 * queue it back to outqueue for retransmit.
                                                 * Note that we don't need to queue it back to
                                                 * waitpdu[] queue as returning failure from
                                                 * here will force a reconnect, which will anyways
                                                 * re-queue everything from waitpdu[] to outqueue.
                                                 */
                                                rpc_return_to_outqueue(rpc, rpc->pdu);
                                                rpc->pdu = NULL;

                                                #ifdef HAVE_MULTITHREADING
                                                if (rpc->multithreading_enabled) {
                                                        nfs_mt_mutex_unlock(&rpc->rpc_mutex);
                                                }
                                                #endif /* HAVE_MULTITHREADING */
                                        }

                                        rpc_set_error(rpc, "adjust_inbuf failed for socket fd %d",
                                                      rpc->fd);
                                        RPC_LOG(rpc, 2, "adjust_inbuf failed for socket fd %d",
                                                rpc->fd);
                                        return -1;
                                }

                                /* Copy the prefetched bytes into inbuf */
                                *((uint32_t *)(void *)rpc->inbuf) = htonl(rpc->rm_xid[1]);
                                if (prefetch == 8) {
                                        memcpy(rpc->inbuf + 4, &rpc->rm_xid[2], 4);
                                }

                                /* but set inpos to 0, we will update it above
                                 * that we have already read these bytes in
                                 * PAYLOAD and FRAGMENT
                                 */
                                rpc->rm_prefetch = prefetch;
                                rpc->inpos = 0;   

                                if (!rpc->is_server_context && !rpc->reading_call) {
                                        /* Unknown xid, either unsolicited
                                         * or an xid we have cancelled
                                         */
                                        if (rpc->pdu == NULL) {
                                                rpc->state = READ_UNKNOWN;
                                                continue;
                                        }
                                }
                                continue;
                        case READ_FRAGMENT:
                                if (rpc_add_fragment(rpc, rpc->inbuf, rpc->inpos) != 0) {
                                        rpc_set_error(rpc, "Failed to queue fragment for reassembly.");
                                        return -1;
                                }
                                rpc->state = READ_RM;
                                rpc->inpos  = 0;
                                continue;
                        case READ_UNKNOWN:
                                rpc->state = READ_RM;
                                rpc->inpos  = 0;
                                continue;
                        case READ_PAYLOAD:
                                if (rpc->fragments) {
                                        rpc->buf = rpc_reassemble_pdu(rpc, &rpc->pdu_size);
                                        if (rpc->buf == NULL) {
                                                return -1;
                                        }
                                } else {
                                        rpc->buf = rpc->inbuf;
                                }
#ifdef HAVE_NFS4_2
                                if (rpc->reading_call) {
                                        int ret;

                                        rpc->reading_call = 0;
                                        rpc->state = READ_RM;
                                        rpc->inpos = 0;
                                        ret = nfs4_cb_process_call(rpc, rpc->buf,
                                                                   rpc->pdu_size);
                                        if (rpc->fragments) {
                                                free(rpc->buf);
                                                rpc->buf = NULL;
                                                rpc_free_all_fragments(rpc);
                                        }
                                        if (ret != 0) {
                                                return -1;
                                        }
                                        if (rpc->fd != saved_fd ||
                                            rpc->is_connected != saved_is_connected) {
                                                return 0;
                                        }
                                        break;
                                }
#endif /* HAVE_NFS4_2 */
                                if (rpc->pdu) {
                                	/* pdu_size is the RPC message length; +4 for record marker */
                                	rpc->pdu->resp_size = rpc->pdu_size + 4;
                                }
                                if (rpc_process_pdu(rpc, rpc->buf, rpc->pdu_size) != 0) {
                                        rpc_set_error(rpc, "Invalid/garbage pdu"
                                                      " received from server. "
                                                      "Closing socket");
                                        return -1;
                                }
                                if (rpc->fd != saved_fd ||
                                    rpc->is_connected != saved_is_connected) {
                                        /*
                                         * A callback replaced the connection
                                         * under us, so we must not carry on
                                         * reading with state that belongs to
                                         * the old one. The reply we just
                                         * processed still has to be released,
                                         * or every reconnect driven from a
                                         * callback leaks its PDU, which is
                                         * what the mount sequence does at each
                                         * step as it moves between portmap,
                                         * mountd and nfsd.
                                         *
                                         * Finishing here cannot invoke a
                                         * callback twice: free_pdu is only set
                                         * on the zero-copy read path, and that
                                         * path breaks out before running any
                                         * callback, so it cannot be what
                                         * changed the connection.
                                         */
                                        rpc_finished_pdu(rpc);
                                        return 0;
                                }
#ifdef HAVE_LIBKRB5
                                /*
                                 * Since we don't do zero-copy reads for
                                 * KRB5I/KRB5P we are basically finished
                                 * processing the reply at this point.
                                 */
                                if (rpc->sec == RPC_SEC_KRB5I ||
                                    rpc->sec == RPC_SEC_KRB5P) {
                                        goto payload_finished;
                                }
#endif /* HAVE_LIBKRB5 */
                                /* We do not have rpc->pdu for server context */
                                if (rpc->pdu && rpc->pdu->free_zdr) {
                                        if (rpc->program == NFS_PROGRAM && rpc->version == NFS_V3) {
                                                /*
                                                 * If the READ failed, bail out here as there is no
                                                 * data.
                                                 */
                                                const READ3res *res = (READ3res *)(void *) rpc->pdu->zdr_decode_buf;
                                                if (res->status != NFS3_OK) {
                                                        goto payload_finished;
                                                }
                                        }
                                        if (rpc->program == NFS4_PROGRAM && rpc->version == NFS_V4) {
                                                /*
                                                 * Same for v4. The COMPOUND status is the status of
                                                 * the last op, which for a zero-copy read is the READ.
                                                 */
                                                const COMPOUND4res *res = (COMPOUND4res *)(void *) rpc->pdu->zdr_decode_buf;
                                                if (res->status != NFS4_OK) {
                                                        goto payload_finished;
                                                }
                                        }

                                        /*
                                         * We are doing zero-copy read.
                                         * pdu->read_count is the amount of read data returned by
                                         * the server in this RPC response.
                                         */
                                        if (!zdr_uint32_t(&rpc->pdu->zdr, &rpc->pdu->read_count)) {
                                                if (rpc->fragments) {
                                                        free(rpc->buf);
                                                        rpc->buf = NULL;
                                                        rpc_free_all_fragments(rpc);
                                                }
                                                return -1;
                                        }

                                        /*
                                         * Now pos is pointing at the start of data, and
                                         * rpc->buf/rpc->pdu_size is the record we just
                                         * processed, so "rpc->pdu_size - pos" is the number
                                         * of data bytes we hold. For a single record that is
                                         * rpc->inbuf and is less than ZCRP, since we clamped
                                         * the read size to ZCRP above. For a reply that came
                                         * in fragments it is the reassembly buffer and the
                                         * whole record, so the entire read payload and not
                                         * bounded by ZCRP. rpc->inpos cannot be used here: in
                                         * the reassembled case it only covers the last
                                         * fragment.
                                         */
                                        pos = zdr_getpos(&rpc->pdu->zdr);
                                        count = rpc->pdu_size - pos;
                                        assert(rpc->fragments || count <= ZCRP);
                                        /*
                                         * No sane server will return more read data than we asked for.
                                         * If the server is buggy and does send more, we discard the extra
                                         * data.
                                         */
                                        if (rpc->pdu->read_count > rpc->pdu->requested_read_count) {
                                                rpc->pdu->read_count = rpc->pdu->requested_read_count;
                                        }

                                        /*
                                         * Clamp count to the actual data read, minus any padding.
                                         */
                                        if (count > rpc->pdu->read_count) {
                                                count = rpc->pdu->read_count;
                                        }
                                        if (rpc->pdu->in.remaining_size > rpc->pdu->read_count) {
                                                /* we got a short read */
                                                rpc_shrink_cursor(rpc, &rpc->pdu->in, rpc->pdu->read_count);
                                                assert(rpc->pdu->in.remaining_size == rpc->pdu->read_count);
                                        }

                                        /* XXX With the above two clamps, can this still happen ? */
                                        if (rpc->pdu->in.remaining_size < count) {
                                                count = rpc->pdu->in.remaining_size;
                                        }
                                        rpc_memcpy_cursor(rpc, &rpc->pdu->in, &rpc->buf[pos], count);

                                        if (rpc->pdu->in.remaining_size == 0) {
                                                // handle padding?
                                        } else if (rpc->fragments) {
                                                /*
                                                 * A reassembled record is whole,
                                                 * so there is nothing left on
                                                 * the socket for this reply. If
                                                 * it still claims more read data
                                                 * than the record carried it is
                                                 * malformed, and continuing into
                                                 * READ_IOVEC would consume the
                                                 * next record as payload and
                                                 * desync the stream.
                                                 */
                                                rpc_set_error(rpc, "READ reply declares "
                                                              "more data than the "
                                                              "reassembled record holds");
                                                free(rpc->buf);
                                                rpc->buf = NULL;
                                                rpc_free_all_fragments(rpc);
                                                return -1;
                                        } else {
                                                if (rpc->pdu->read_count - count >
                                                    rpc->rm_xid[0] - (pos + count)) {
                                                        rpc_set_error(rpc, "READ reply declares "
                                                                      "more data than its "
                                                                      "record holds");
                                                        return -1;
                                                }
                                                rpc->pdu->read_count -= count;
                                                rpc->state = READ_IOVEC;
                                                rpc->inpos  = 0;
                                                rpc->rm_xid[0] -= pos + count;
                                                continue;
                                        }
                                }
                        payload_finished:
                                if (rpc->fragments) {
                                        free(rpc->buf);
                                        rpc->buf = NULL;
                                        rpc_free_all_fragments(rpc);
                                        count = 0;
                                } else {
                                        /* Unread tail of a zero-copy reply we did not copy */
                                        count = rpc->rm_xid[0] - rpc->pdu_size;
                                }
                                rpc_finished_pdu(rpc);
                                if (count > 0 && rpc->fd == saved_fd) {
                                        rpc->rm_xid[0] = count;
                                        rpc->state = READ_PADDING;
                                        rpc->inpos = 0;
                                        continue;
                                }
                                break;
                        case READ_IOVEC:
                                rpc->pdu->read_count -= rpc->pdu_size;
                                if (rpc->rm_xid[0] < rpc->pdu_size) {
                                        return -1;
                                }
                                rpc->rm_xid[0] -= rpc->pdu_size;
                                if (!rpc->rm_xid[0]) {
                                        rpc_finished_pdu(rpc);
                                        break;
                                }
                                rpc->state = READ_PADDING;
                                rpc->inpos  = 0;
                                continue;
                        case READ_PADDING:
                                rpc_finished_pdu(rpc);
                                break;
                        }
                }
	}

	return 0;
}

static void
maybe_call_connect_cb(struct rpc_context *rpc, int status)
{
	rpc_cb tmp_cb = rpc->connect_cb;

	if (rpc->connect_cb == NULL) {
		return;
	}

	rpc->connect_cb = NULL;
	tmp_cb(rpc, status, rpc->error_string, rpc->connect_data);
}

void
rpc_cancel_connect(struct rpc_context *rpc)
{
	maybe_call_connect_cb(rpc, RPC_STATUS_CANCEL);
}

/*
 * Return value of -1 indicates that the timeout scan discovered one or more
 * RPCs with major timeout and caller MUST terminate the connection to try fix
 * things.
 */
static int
rpc_timeout_scan(struct rpc_context *rpc)
{
	struct rpc_pdu *pdu;
	struct rpc_pdu *next_pdu;
	uint64_t t = rpc_current_time();
	unsigned int i;
	/* Milliseconds since last successful RPC response on this transport */
	const int last_rpc_msecs =
		((rpc->last_successful_rpc_response == 0) ? -1 :
		 (t - rpc->last_successful_rpc_response));
	bool_t need_reconnect = FALSE;

        /*
         * Only scan once per second.
         */
        if (t <= rpc->last_timeout_scan + 1000) {
                return 0;
        }
        rpc->last_timeout_scan = t;

#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */

        /*
         * First check requests that have timed out while sitting in outqueue.
         * These have not been sent to the server so do not indicate any issue
         * with server or connection, hence we do not take any corrective
         * action based on these request timeouts.
         */
	for (pdu = rpc->outqueue.head; pdu; pdu = next_pdu) {
		next_pdu = pdu->next;

		if (pdu->timeout == 0) {
			/* no timeout for this pdu */
			continue;
		}
		if (t < pdu->timeout) {
			/* not expired yet */
			continue;
		}

		/* Timed out w/o being sent */
		INC_STATS(rpc, num_timedout_in_outqueue);

                /*
                 * rpc->retrans > 0 implies that user wants us to retransmit
                 * timed out RPCs. Note that we treat non-zero rpc->retrans
                 * as hard mount, so we just advance the timeout values for
                 * this RPC and leave it in the outqueue.
                 * Since these have not been sent to the server, they don't
                 * signify any issue with the server or the connection and
                 * hence major timeout has no special significance for such
                 * requests.
                 */
                if (!pdu->do_not_retry && rpc->retrans > 0) {
                        /*
                         * Ask pdu_set_timeout() to advance pdu->timeout and
                         * pdu->major_timeout. Note that major_timeout has no
                         * special significance for requests timing out in
                         * outqueue.
                         */
                        pdu->timeout = 0;
                        pdu->major_timeout = 0;
                        pdu_set_timeout(rpc, pdu, t);

                        RPC_LOG(rpc, 2, "[pdu %p] Request timed out in outqueue, "
                                "will send when connection allows!", pdu);
                } else {
		        if (rpc_remove_pdu_from_queue(&rpc->outqueue, pdu)) {
                                assert(rpc->stats.outqueue_len > 0);
                                rpc->stats.outqueue_len--;
                        }
			rpc_set_error_locked(rpc, "command timed out");
                        if (pdu->cb) {
                                pdu->cb(rpc, RPC_STATUS_TIMEOUT,
                                        NULL, pdu->private_data);
                        }
			rpc_free_pdu(rpc, pdu);
		}
	}

	/*
	 * Now look for requests in waitpdu. These are requests which have
	 * been sent to server and we are awaiting response from the server.
	 * These may indicate an unresponsive server and/or bad connection.
	 * We log a message on major_timeout and try recovery by dropping
	 * existing connection and creting a new one.
	 */
	for (i = 0; i < rpc->num_hashes; i++) {
		struct rpc_queue *q;

                q = &rpc->waitpdu[i];
		for (pdu = q->head; pdu; pdu = next_pdu) {
			next_pdu = pdu->next;

			if (pdu->timeout == 0) {
				/* no timeout for this pdu */
				continue;
			}
			if (t < pdu->timeout && t < pdu->major_timeout) {
				/* not expired yet */
				continue;
			}

			/* Timed out waiting for response */
                        if (t >= pdu->timeout) {
                                INC_STATS(rpc, num_timedout);
                        }

                        rpc_remove_pdu_from_queue(q, pdu);
			rpc->waitpdu_len--;

			/*
			 * rpc->retrans > 0 implies that user wants us to
			 * retransmit timed out RPCs. We update the timeout
			 * values for these RPCs and move them to outqueue for
			 * retransmit.
			 */
			if (!pdu->do_not_retry && rpc->retrans > 0) {
				/* Ask pdu_set_timeout() to set pdu->timeout */
				pdu->timeout = 0;

				if (t >= pdu->major_timeout) {
					/* Timed out waiting for response */
					INC_STATS(rpc, num_major_timedout);

					/* Ask pdu_set_timeout() to set pdu->major_timeout */
					pdu->major_timeout = 0;
					if (!pdu->snr_logged) {
						/* Log only once for an RPC */
						pdu->snr_logged = TRUE;
						RPC_LOG(rpc, 1, "[pdu %p] Server %s "
							"not responding, still trying",
							pdu, rpc->server);
					}
					if (!need_reconnect) {
						need_reconnect = (last_rpc_msecs > rpc->timeout);
					}
				}
				/* Reset the RPC timeout values as appropriate */
				pdu_set_timeout(rpc, pdu, t);

#ifdef HAVE_RDMA
				/* RPC-over-RDMA only retransmits on a new connection */
				if (rpc->is_rdma) {
					rpc_rdma_release_pdu(rpc, pdu);
					need_reconnect = TRUE;
				}
#endif /* HAVE_RDMA */

				/* queue it back to outqueue for retransmit */
				rpc_return_to_outqueue(rpc, pdu);
			} else {
				// qqq move to a temporary queue and process after
				// we drop the mutex
				rpc_set_error_locked(rpc, "command timed out");
                                if (pdu->cb) {
                                        pdu->cb(rpc, RPC_STATUS_TIMEOUT,
                                                NULL, pdu->private_data);
                                }
				rpc_free_pdu(rpc, pdu);
			}
		}
	}
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */

	if (need_reconnect) {
		RPC_LOG(rpc, 2, "rpc_timeout_scan: Recovery action needed for fd %d",
			rpc->fd);
	}

	return (need_reconnect ? -1 : 0);
}

#ifdef HAVE_NFS4_2
/*
 * The reply to a keepalive SEQUENCE. There is nothing to do with a good one.
 * A bad one means the session is no longer there, which is what happens when
 * the lease ran out before we got here, so drop it rather than keep sending
 * into it.
 */
static void
renew_session_cb(struct rpc_context *rpc, int status, void *command_data,
                 void *private_data _U_)
{
	COMPOUND4res *res = command_data;

	if (status == RPC_STATUS_SUCCESS && res && res->status == NFS4_OK) {
		return;
	}
	if (status == RPC_STATUS_CANCEL) {
		return;
	}

	RPC_LOG(rpc, 1, "NFSv4 session keepalive failed, the session is gone. "
		"The context has to be remounted.");
	nfs4_session_destroy(rpc);
}

/*
 * A session whose lease is never renewed is reaped by the server, and every
 * COMPOUND after that fails. Ordinary traffic renews the lease for free,
 * since any SEQUENCE does, so this only has to cover a connection that has
 * gone quiet: nfs4_pdu_take_slot() pushes the deadline out on every request,
 * and this sends a SEQUENCE of its own if the deadline is ever reached.
 *
 * Driven from rpc_service(), so it needs the application to keep servicing
 * the context. One that has stopped doing even that is not going to notice
 * the session either way.
 */
static void
rpc_nfs4_maybe_renew_session(struct rpc_context *rpc)
{
	uint64_t now;

	if (!rpc->is_connected || !rpc_nfs4_session_is_valid(rpc)) {
		return;
	}

	now = rpc_current_time();
	if (rpc->nfs4_renew_due == 0) {
		rpc->nfs4_renew_due = now + NFS4_SESSION_RENEW_MSECS;
		return;
	}
	if (now < rpc->nfs4_renew_due) {
		return;
	}

	/*
	 * Move the deadline before sending, not after, so that a failure to
	 * queue does not turn into one attempt per call.
	 */
	rpc->nfs4_renew_due = now + NFS4_SESSION_RENEW_MSECS;
	if (rpc_nfs4_renew_session_task(rpc, renew_session_cb, NULL) == NULL) {
		RPC_LOG(rpc, 2, "failed to queue an NFSv4 session keepalive. "
			"%s", rpc_get_error(rpc));
		return;
	}
	RPC_LOG(rpc, 2, "sent an NFSv4 session keepalive");
}
#endif /* HAVE_NFS4_2 */

static void
nfs40_renew_lock(struct rpc_context *rpc)
{
#ifdef HAVE_MULTITHREADING
	if (rpc->multithreading_enabled) {
		nfs_mt_mutex_lock(&rpc->nfs40_renew_mutex);
	}
#endif /* HAVE_MULTITHREADING */
	(void)rpc;
}

static void
nfs40_renew_unlock(struct rpc_context *rpc)
{
#ifdef HAVE_MULTITHREADING
	if (rpc->multithreading_enabled) {
		nfs_mt_mutex_unlock(&rpc->nfs40_renew_mutex);
	}
#endif /* HAVE_MULTITHREADING */
	(void)rpc;
}

/* Doubles from 1s on each consecutive failure, capped at the interval. */
static uint64_t
nfs40_renew_retry(struct rpc_context *rpc)
{
	uint64_t retry = rpc->nfs40_renew_backoff ?
	                 rpc->nfs40_renew_backoff * 2 : 1000;

	if (retry > rpc->nfs40_renew_interval) {
		retry = rpc->nfs40_renew_interval;
	}
	rpc->nfs40_renew_backoff = retry;
	return retry;
}

static void
nfs40_stop_renew_locked(struct rpc_context *rpc)
{
	rpc->nfs40_renew_enabled = 0;
	rpc->nfs40_renew_pending = 0;
	rpc->nfs40_renew_due = 0;
	rpc->nfs40_renew_backoff = 0;
	rpc->nfs40_renew_epoch++;
}

void rpc_nfs40_stop_renew(struct rpc_context *rpc)
{
	nfs40_renew_lock(rpc);
	nfs40_stop_renew_locked(rpc);
	nfs40_renew_unlock(rpc);
}

void rpc_nfs40_start_renew(struct rpc_context *rpc, uint64_t clientid,
                           uint32_t lease_seconds)
{
	nfs40_renew_lock(rpc);
	nfs40_stop_renew_locked(rpc);
	rpc->nfs40_clientid = clientid;
	rpc->nfs40_renew_interval = (uint64_t)lease_seconds * 500;
	rpc->nfs40_renew_due = rpc_current_time() + rpc->nfs40_renew_interval;
	rpc->nfs40_renew_enabled = 1;
	nfs40_renew_unlock(rpc);
}

/* Milliseconds until rpc_service() next has renewal work, or -1 for none. */
int rpc_nfs40_renew_delay(struct rpc_context *rpc)
{
	uint64_t now, remaining;
	int delay = -1;

	if (!rpc->nfs40_renew_enabled) {
		return -1;
	}
	nfs40_renew_lock(rpc);
	if (rpc->is_connected && rpc->nfs40_renew_enabled) {
		now = rpc_current_time();
		remaining = rpc->nfs40_renew_due > now ?
		            rpc->nfs40_renew_due - now : 0;
		delay = remaining < INT_MAX ? (int)remaining : INT_MAX;
	}
	nfs40_renew_unlock(rpc);
	return delay;
}

static void
nfs40_renew_cb(struct rpc_context *rpc, int status, void *command_data,
               void *private_data)
{
	COMPOUND4res *res = NULL;
	uint32_t epoch = (uint32_t)(uintptr_t)private_data;
	uint64_t now;

	if (status == RPC_STATUS_SUCCESS) {
		res = command_data;
	}
	nfs40_renew_lock(rpc);
	if (epoch != rpc->nfs40_renew_epoch || !rpc->nfs40_renew_enabled) {
		nfs40_renew_unlock(rpc);
		return;
	}
	rpc->nfs40_renew_pending = 0;
	now = rpc_current_time();
	if (res && (res->status == NFS4_OK ||
	            res->status == NFS4ERR_CB_PATH_DOWN)) {
		rpc->nfs40_renew_due = now + rpc->nfs40_renew_interval;
		rpc->nfs40_renew_backoff = 0;
		nfs40_renew_unlock(rpc);
		RPC_LOG(rpc, 2, "NFSv4.0 lease renewed");
	} else if (res && (res->status == NFS4ERR_EXPIRED ||
	                   res->status == NFS4ERR_STALE_CLIENTID)) {
		rpc->nfs40_state_error = res->status;
		nfs40_stop_renew_locked(rpc);
		nfs40_renew_unlock(rpc);
		RPC_LOG(rpc, 1, "NFSv4.0 lease lost (%s); context must be remounted",
		        nfsstat4_to_str(res->status));
	} else {
		rpc->nfs40_renew_due = now + nfs40_renew_retry(rpc);
		nfs40_renew_unlock(rpc);
		RPC_LOG(rpc, 1, "NFSv4.0 RENEW failed (RPC %d, NFS %d)",
		        status, res ? (int)res->status : -1);
	}
}

/* A RENEW still pending when due is cancelled and resent, if fully sent. */
static void
rpc_nfs40_maybe_renew(struct rpc_context *rpc)
{
	uint64_t now;
	uint32_t epoch, stale_xid;
	int stalled;
	struct rpc_pdu *pdu;

	if (!rpc->nfs40_renew_enabled) {
		return;
	}
	nfs40_renew_lock(rpc);
	if (!rpc->is_connected || !rpc->nfs40_renew_enabled) {
		nfs40_renew_unlock(rpc);
		return;
	}
	now = rpc_current_time();
	if (now < rpc->nfs40_renew_due) {
		nfs40_renew_unlock(rpc);
		return;
	}
	stalled = rpc->nfs40_renew_pending;
	stale_xid = rpc->nfs40_renew_xid;
	epoch = rpc->nfs40_renew_epoch;
	nfs40_renew_unlock(rpc);

	if (stalled && rpc_cancel_sent_pdu(rpc, stale_xid) != 0) {
		/* Not fully written yet; a new one would only queue behind it. */
		nfs40_renew_lock(rpc);
		if (epoch == rpc->nfs40_renew_epoch) {
			rpc->nfs40_renew_due = now + rpc->nfs40_renew_interval / 2;
		}
		nfs40_renew_unlock(rpc);
		RPC_LOG(rpc, 1, "NFSv4.0 RENEW still unsent, waiting");
		return;
	}

	nfs40_renew_lock(rpc);
	if (epoch != rpc->nfs40_renew_epoch) {
		nfs40_renew_unlock(rpc);
		return;
	}
	epoch = ++rpc->nfs40_renew_epoch;
	rpc->nfs40_renew_due = now + rpc->nfs40_renew_interval / 2;
	rpc->nfs40_renew_pending = 1;
	nfs40_renew_unlock(rpc);
	if (stalled) {
		RPC_LOG(rpc, 1, "NFSv4.0 RENEW got no reply, sending another");
	}

	/* Unlocked: queueing takes rpc_mutex. */
	pdu = rpc_nfs40_renew_task(rpc, nfs40_renew_cb,
	                           (void *)(uintptr_t)epoch);
	nfs40_renew_lock(rpc);
	if (epoch == rpc->nfs40_renew_epoch) {
		if (pdu) {
			rpc->nfs40_renew_xid = pdu->xid;
		} else {
			rpc->nfs40_renew_pending = 0;
			rpc->nfs40_renew_due = now + nfs40_renew_retry(rpc);
		}
	}
	nfs40_renew_unlock(rpc);
	if (pdu == NULL) {
		RPC_LOG(rpc, 1, "Failed to queue NFSv4.0 RENEW: %s",
		        rpc_get_error(rpc));
		return;
	}
	RPC_LOG(rpc, 2, "Queued NFSv4.0 RENEW");
}

/* State recovery is not implemented. Report a terminal context failure only
 * after reply callbacks have returned, never by destroying state in a callback.
 */
static int
rpc_nfs40_check_state(struct rpc_context *rpc)
{
	char error[160];

	if (!rpc->nfs40_state_error)
		return 0;
	rpc_nfs40_stop_renew(rpc);
	snprintf(error, sizeof(error),
	         "NFSv4.0 client state lost: %s (%u); recreate the context",
	         nfsstat4_to_str(rpc->nfs40_state_error), rpc->nfs40_state_error);
	/* Wake pending synchronous/background callers too. Cleanup callbacks may
	 * change diagnostics, so publish the terminal reason after draining work.
	 */
	rpc_error_all_pdus(rpc, error);
	rpc_set_error(rpc, "%s", error);
	return -1;
}

int
rpc_service(struct rpc_context *rpc, int revents)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);
	if (rpc_nfs40_check_state(rpc) < 0)
		return -1;

	if (rpc->reconnect_due) {
		/* Requests are back in outqueue; honor their timeout policy
		 * without letting a retry bypass the transport backoff. */
		rpc_timeout_scan(rpc);
		if (!rpc->reconnect_due || rpc_current_time() < rpc->reconnect_due)
			return 0;
		rpc->reconnect_due = 0;
		return rpc_reconnect_requeue(rpc);
	}

#ifdef HAVE_NFS4_2
        nfs4_service_delayed(rpc);
#endif

	/*
	 * rpc_timeout_scan() will return -1 to indicate that we need to perform
	 * recovery action by reconnecting and queueing all RPCs on the new
	 * connection. Schedule reconnect and requeue and return. Once the new
	 * connection is ready, events will be processed for that.
	 */
	if (rpc_timeout_scan(rpc) != 0) {
		return rpc_reconnect_requeue(rpc);
	}
	if (rpc->reconnect_due) {
		/* An AUTH_TLS probe timed out and gave up the connection */
		return 0;
	}
	rpc_nfs40_maybe_renew(rpc);

#ifdef HAVE_NFS4_2
	rpc_nfs4_maybe_renew_session(rpc);
#endif /* HAVE_NFS4_2 */

#ifdef HAVE_RDMA
	if (rpc->is_rdma) {
		int err = 0;

		switch (rpc_rdma_service(rpc, &err)) {
		case RPC_RDMA_EV_NONE:
			break;
		case RPC_RDMA_EV_CONNECTED:
			rpc->is_connected = 1;
			RPC_LOG(rpc, 2, "RDMA connection established");
			maybe_call_connect_cb(rpc, RPC_STATUS_SUCCESS);
			break;
		case RPC_RDMA_EV_CONNECT_FAILED:
			if (rpc->connect_cb == reconnect_cb)
				return rpc_reconnect_failed(rpc, err);
			maybe_call_connect_cb(rpc, RPC_STATUS_ERROR);
			return -1;
		case RPC_RDMA_EV_DISCONNECTED:
			return rpc_reconnect_requeue(rpc);
		}
		if (rpc_nfs40_check_state(rpc) < 0)
			return -1;
		if (rpc->is_rdma && rpc->is_connected &&
		    rpc_outqueue_present(rpc) && rpc_write_to_socket(rpc) != 0) {
			return rpc_reconnect_requeue(rpc);
		}
		return 0;
	}
#endif /* HAVE_RDMA */

	if (revents == -1 || revents & (POLLERR|POLLHUP)) {
		int connect_error = 0;
		if (revents != -1 && revents & POLLERR) {

			int err = 0;
			socklen_t err_size = sizeof(err);

			if (getsockopt(rpc->fd, SOL_SOCKET, SO_ERROR,
				(char *)&err, &err_size) != 0 || err != 0) {
				if (err == 0) {
					err = errno;
				}
				connect_error = err;
				rpc_set_error(rpc, "rpc_service: socket error "
						    "%s(%d).",
						    strerror(err), err);
			} else {
				rpc_set_error(rpc, "rpc_service: POLLERR, "
						   "Unknown socket error.");
			}
		} else if (revents != -1 && revents & POLLHUP) {
#ifdef WIN32
			connect_error = WSAECONNRESET;
#else
			connect_error = ECONNRESET;
#endif
			rpc_set_error(rpc, "Socket failed with POLLHUP");
		}
		if (rpc->auto_reconnect) {
			if (!rpc->is_connected && rpc->connect_cb == reconnect_cb &&
			    connect_error != 0)
				return rpc_reconnect_failed(rpc, connect_error);
			return rpc_reconnect_requeue(rpc);
		}
		rpc_nfs40_stop_renew(rpc);
		maybe_call_connect_cb(rpc, RPC_STATUS_ERROR);
		return -1;

	}

	if (rpc->is_connected == 0 && rpc->fd != -1 && (revents & POLLOUT)) {
		int err = 0;
		socklen_t err_size = sizeof(err);

		if (getsockopt(rpc->fd, SOL_SOCKET, SO_ERROR,
				(char *)&err, &err_size) != 0 || err != 0) {
			if (err == 0) {
				err = errno;
			}
			rpc_set_error(rpc, "rpc_service: socket error "
				  	"%s(%d) while connecting.",
					strerror(err), err);
			if (rpc->connect_cb == reconnect_cb)
				return rpc_reconnect_failed(rpc, err);
			maybe_call_connect_cb(rpc, RPC_STATUS_ERROR);
			return -1;
		}

		rpc->is_connected = 1;
		RPC_LOG(rpc, 2, "connection established on fd %d", rpc->fd);
		maybe_call_connect_cb(rpc, RPC_STATUS_SUCCESS);
		return 0;
	}

#ifdef HAVE_TLS
	/*
	 * We perform TLS handshake in a nonblocking fashion, i.e., we don't
	 * block on recv() and send(), so if we get a POLLIN or POLLOUT event
	 * during TLS handshake we must advance the TLS handshake process by
	 * calling do_tls_handshake() again. do_tls_handshake() will return
	 * TLS_HANDSHAKE_IN_PROGRESS if it needs to wait for network IO, o/w
	 * it'll complete the handshake process.
	 * Note that do_tls_handshake() can correctly handle multiple calls and
	 * it can advance the handshake process till it either completes successfully
	 * or fails.
	 */
	if (rpc->tls_context.state == TLS_HANDSHAKE_IN_PROGRESS &&
			(revents & (POLLOUT | POLLIN))) {
		struct tls_cb_data *data = &rpc->tls_context.data;

		/* Should be only doing this for secure transport */
		assert(rpc->use_tls);

		rpc->tls_context.state = do_tls_handshake(rpc);

		switch (rpc->tls_context.state) {
			case TLS_HANDSHAKE_IN_PROGRESS:
				RPC_LOG(rpc, 2, "do_tls_handshake() returned "
						"TLS_HANDSHAKE_IN_PROGRESS on fd %d",
					rpc->fd);
				break;
			case TLS_HANDSHAKE_COMPLETED:
				RPC_LOG(rpc, 2, "do_tls_handshake() returned "
						"TLS_HANDSHAKE_COMPLETED on fd %d",
					rpc->fd);
				data->cb(rpc, RPC_STATUS_SUCCESS, NULL, data->private_data);
				break;
			case TLS_HANDSHAKE_FAILED:
				RPC_LOG(rpc, 1, "do_tls_handshake() returned "
						"TLS_HANDSHAKE_FAILED on fd %d",
					rpc->fd);
				data->cb(rpc, RPC_STATUS_ERROR, "TLS_HANDSHAKE_FAILED",
					 data->private_data);
				break;
			default:
				/* Should not return any other status */
				assert(0);
		}

		return 0;
	}
#endif /* HAVE_TLS */

	if (revents & POLLIN) {
		if (rpc_read_from_socket(rpc) != 0) {
                        if (rpc->is_server_context) {
                                return -1;
                        } else {
#ifdef HAVE_TLS
				/*
				 * TODO: read from ktls sockets will fail with EIO
				 *       if TLS records of type other than data
				 *       (e.g., alert or handshake) are received.
				 *       We will need to issue a recvmsg() call
				 *       with enough cmsg space to fetch the
				 *       record type and data correctly.
				 *       We can then log that here to help the
				 *       user. In any case the only valid course
				 *       of action is to terminate the connection
				 *       and reconnect so that we can correctly
				 *       re-auth.
				 */
#endif /* HAVE_TLS */
                                return rpc_reconnect_requeue(rpc);
                        }
		}
	}

	if (rpc_nfs40_check_state(rpc) < 0)
		return -1;

#ifdef HAVE_TLS
	/*
	 * For secure NFS connections we should never write to the socket w/o
	 * properly completing the TLS handshake. Note that we do allow reads
	 * from the socket as we would want to read response to the AUTH_TLS
	 * NULL RPC.
	 */
	if (rpc->use_tls && (rpc->tls_context.state != TLS_HANDSHAKE_COMPLETED)) {
                RPC_LOG(rpc, 2, "TLS handshake state %d on fd %d, skipping socket write!",
			rpc->tls_context.state, rpc->fd);
                return 0;
        }
#endif

	if ((revents & POLLOUT) && rpc_outqueue_present(rpc)) {
		if (rpc_write_to_socket(rpc) != 0) {
                        if (rpc->is_server_context) {
                                return -1;
                        } else {
                                return rpc_reconnect_requeue(rpc);
                        }
		}
	}

	return 0;
}

/*
 * Set resiliency related paramters for the RPC context.
 * Following are the resiliency parameters for RPC transport:
 * 1. num_tcp_reconnect:
 *    Number of times TCP reconnection is allowed before giving up.
 *    -1 indicates retry indefinitely.
 * 2. timeout:
 *    How long we wait for an RPC response before retrying the RPC?
 *    0 or -1 indicates infinite timeout.
 * 3. retrans:
 *    Number of times an RPC is retried before we consider it a "major timeout"
 *    and take further recovery actions which might involve reconnection.
 */
void
rpc_set_resiliency(struct rpc_context *rpc,
		   int num_tcp_reconnect,
		   int timeout_msecs,
		   int retrans)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

        /* we can not connect and not reconnect on a server context. */
        if (rpc->is_server_context) {
                return;
        }

	rpc->auto_reconnect = num_tcp_reconnect;
	rpc->timeout = timeout_msecs;
	rpc->retrans = retrans;
}


void
rpc_set_tcp_syncnt(struct rpc_context *rpc, int v)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	rpc->tcp_syncnt = v;
}

#ifndef TCP_SYNCNT
#define TCP_SYNCNT        7
#endif

static int
rpc_connect_sockaddr_async(struct rpc_context *rpc)
{
        struct sockaddr_storage *s = &rpc->s;
        socklen_t socksize;
	rpc->connect_errno = 0;

	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	/*
	 * The user asked for the server name to be resolved afresh on every
	 * reconnect, rather than reusing the address we resolved on the
	 * initial connect. rpc_reconnect_requeue() sets resolve_server.
	 */
	if (rpc->resolve_server) {
		int ret;

		if (rpc->server == NULL) {
			rpc->resolve_server = 0;
			rpc_set_error(rpc, "Cannot resolve on reconnect, "
				      "server name is not known");
			return -1;
		}

		RPC_LOG(rpc, 2, "Resolving server %s on reconnect (port %d)",
			rpc->server, rpc->port);

		/*
		 * Left set across the call, rpc_set_sockaddr() uses it to
		 * decide whether to report an address change.
		 */
		ret = rpc_set_sockaddr(rpc, rpc->server, rpc->port);
		rpc->resolve_server = 0;
		if (ret != 0) {
			return -1;
		}
	}

#ifdef HAVE_RDMA
	if (rpc->is_rdma) {
		return rpc_rdma_connect(rpc);
	}
#endif /* HAVE_RDMA */

	switch (s->ss_family) {
	case AF_INET:
		socksize = sizeof(struct sockaddr_in);
		rpc->fd = create_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		if (rpc->fd == -1) {
			/* Report the socket error, not a bogus bind error */
			break;
		}
		if (set_bind_device(rpc->fd, rpc->ifname) != 0) {
			rpc_set_error (rpc, "Failed to bind to interface");
			return -1;
		}

#ifdef HAVE_NETINET_TCP_H
		if (rpc->tcp_syncnt != RPC_PARAM_UNDEFINED) {
			set_tcp_sockopt(rpc->fd, TCP_SYNCNT, rpc->tcp_syncnt);
		}
#endif
		break;
	case AF_INET6:
		socksize = sizeof(struct sockaddr_in6);
		rpc->fd = create_socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
		if (rpc->fd == -1) {
			/* Report the socket error, not a bogus bind error */
			break;
		}
		if (set_bind_device(rpc->fd, rpc->ifname) != 0) {
			rpc_set_error (rpc, "Failed to bind to interface");
			return -1;
		}

#ifdef HAVE_NETINET_TCP_H
		if (rpc->tcp_syncnt != RPC_PARAM_UNDEFINED) {
			set_tcp_sockopt(rpc->fd, TCP_SYNCNT, rpc->tcp_syncnt);
		}
#endif
		break;
	default:
		rpc_set_error(rpc, "Can not handle AF_FAMILY:%d", s->ss_family);
		return -1;
	}

	if (rpc->fd == -1) {
		rpc_set_error(rpc, "Failed to open socket: %s", strerror(errno));
		return -1;
	}

#if defined(HAVE_NETINET_TCP_H) && defined(TCP_NODELAY)
        set_tcp_sockopt(rpc->fd, TCP_NODELAY, 1);
#endif

	if (rpc->old_fd) {
#ifndef LIBNFS_NO_SOCKET_DUP2
		if (!rpc->no_dup2 && dup2(rpc->fd, rpc->old_fd) == -1) {
			RPC_LOG(rpc, 1, "dup2() onto fd %d failed: %s. Closing "
				"it, the descriptor changes on reconnect",
				rpc->old_fd, strerror(errno));
			rpc->no_dup2 = 1;
		}
		if (!rpc->no_dup2) {
			close(rpc->fd);
			rpc->fd = rpc->old_fd;
		} else
#endif
		{
			close(rpc->old_fd);
			rpc->old_fd = 0;
		}
		if (rpc->reconnect_write_fd != -1) {
			close(rpc->reconnect_write_fd);
			rpc->reconnect_write_fd = -1;
		}
	}

	/* Some systems allow you to set capabilities on an executable
	 * to allow the file to be executed with privilege to bind to
	 * privileged system ports, even if the user is not root.
	 *
	 * Opportunistically try to bind the socket to a low numbered
	 * system port in the hope that the user is either root or the
	 * executable has the CAP_NET_BIND_SERVICE.
	 *
	 * As soon as we fail the bind() with EACCES we know we will never
	 * be able to bind to a system port so we terminate the loop.
	 *
	 * On linux, use
	 *    sudo setcap 'cap_net_bind_service=+ep' /path/executable
	 * to make the executable able to bind to a system port.
	 *
	 * On Windows, there is no concept of privileged ports. Thus
	 * binding will usually succeed.
	 */
	{
		struct sockaddr_storage ss;
		struct sockaddr_in *sin;
#if !defined(PS3_PPU) && !defined(PS2_EE)		
		struct sockaddr_in6 *sin6;
#endif
		static int portOfs = 0;
		const int firstPort = 512; /* >= 512 according to Sun docs */
		const int portCount = IPPORT_RESERVED - firstPort;
		int startOfs, port, rc;

		sin  = (struct sockaddr_in *)&ss;
#if !defined(PS3_PPU) && !defined(PS2_EE)        
		sin6 = (struct sockaddr_in6 *)&ss;
#endif
		if (portOfs == 0) {
			portOfs = rpc_current_time() % 400;
		}
		startOfs = portOfs;
		do {
			rc = -1;
			port = htons(firstPort + portOfs);
			portOfs = (portOfs + 1) % portCount;

			/* skip well-known ports */
			if (!getservbyport(port, "tcp")) {
				memset(&ss, 0, sizeof(ss));

				switch (s->ss_family) {
				case AF_INET:
					sin->sin_port = port;
					sin->sin_family = AF_INET;
#ifdef HAVE_SOCKADDR_LEN
					sin->sin_len =
                                                sizeof(struct sockaddr_in);
#endif
					break;
#if !defined(PS3_PPU) && !defined(PS2_EE)
				case AF_INET6:
					sin6->sin6_port = port;
					sin6->sin6_family = AF_INET6;
#ifdef HAVE_SOCKADDR_LEN
					sin6->sin6_len =
                                                sizeof(struct sockaddr_in6);
#endif
					break;
#endif
				}

				rc = bind(rpc->fd, (struct sockaddr *)&ss,
                                          socksize);
#if !defined(WIN32)
				/* we got EACCES, so don't try again */
				if (rc != 0 && errno == EACCES)
					break;
#endif
			}
		} while (rc != 0 && portOfs != startOfs);
	}

	rpc->is_nonblocking = !set_nonblocking(rpc->fd);
	set_nolinger(rpc->fd);

#ifdef HAVE_NETINET_TCP_H
	/*
	 * Enable keepalive to detect and terminate dead connections when server
	 * TCP stops responding.
	 */
	if (set_keepalive(rpc, rpc->fd) != 0) {
		rpc_set_error(rpc, "Cannot enable keepalive for fd %d: %s",
                              rpc->fd, strerror(errno));
		return -1;
	}
#endif

	if (connect(rpc->fd, (struct sockaddr *)s, socksize) != 0 &&
            errno != EINPROGRESS) {
		rpc->connect_errno = errno;
		rpc_set_error(rpc, "connect() to server failed. %s(%d)",
			      strerror(rpc->connect_errno), rpc->connect_errno);
		return -1;
	}

	return 0;
}

static int
rpc_set_sockaddr(struct rpc_context *rpc, const char *server, int port)
{
	struct addrinfo *ai = NULL;
	int err, i;

	/*
	 * A resolver hiccup should not tear the mount down, so retry a
	 * transient failure a few times. Keep the bound small, this runs on
	 * the caller's event loop thread.
	 */
	for (i = 0, err = 0; i < RESOLVE_RETRIES; i++) {
		if (i) {
			RPC_LOG(rpc, 2, "rpc_set_sockaddr: getaddrinfo(%s) failed "
				"temporarily (%d), retrying", server, err);
#if defined(WIN32)
			Sleep(RESOLVE_RETRY_NSECS / 1000000);
#else
			{
				struct timespec ts = {0, RESOLVE_RETRY_NSECS};
				nanosleep(&ts, NULL);
			}
#endif
		}
		err = getaddrinfo(server, NULL, NULL, &ai);
#ifdef EAI_AGAIN
		/* Only a transient failure is worth another try. */
		if (err != EAI_AGAIN)
			break;
#else
		break;
#endif
	}

	if (err != 0) {
		rpc_set_error(rpc, "Invalid address:%s. "
			      "Can not resolv into IPv4/v6 structure. "
			      "getaddrinfo error %d", server, err);
		return -1;
 	}

	switch (ai->ai_family) {
	case AF_INET:
		if (rpc->resolve_server &&
		    ((struct sockaddr_in *)&rpc->s)->sin_family == AF_INET) {
			const uint32_t o =
				ntohl(((struct sockaddr_in *)&rpc->s)->sin_addr.s_addr);
			const uint32_t n =
				ntohl(((struct sockaddr_in *)(void *)(ai->ai_addr))->sin_addr.s_addr);

			if (o != n) {
				RPC_LOG(rpc, 1, "rpc_set_sockaddr (%s): IPv4 address "
					"changed from %u.%u.%u.%u -> %u.%u.%u.%u",
					server,
					o >> 24, (o >> 16) & 0xff, (o >> 8) & 0xff, o & 0xff,
					n >> 24, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
			}
		}

		((struct sockaddr_in *)&rpc->s)->sin_family = ai->ai_family;
		((struct sockaddr_in *)&rpc->s)->sin_port = htons(port);
		((struct sockaddr_in *)&rpc->s)->sin_addr =
                        ((struct sockaddr_in *)(void *)(ai->ai_addr))->sin_addr;
#ifdef HAVE_SOCKADDR_LEN
		((struct sockaddr_in *)&rpc->s)->sin_len =
                        sizeof(struct sockaddr_in);
#endif
		break;
#if !defined(PS3_PPU) && !defined(PS2_EE)
	case AF_INET6:
		((struct sockaddr_in6 *)&rpc->s)->sin6_family = ai->ai_family;
		((struct sockaddr_in6 *)&rpc->s)->sin6_port = htons(port);
		((struct sockaddr_in6 *)&rpc->s)->sin6_addr =
                        ((struct sockaddr_in6 *)(void *)(ai->ai_addr))->sin6_addr;
#ifdef HAVE_SOCKADDR_LEN
		((struct sockaddr_in6 *)&rpc->s)->sin6_len =
                        sizeof(struct sockaddr_in6);
#endif
		break;
#endif
	}
	freeaddrinfo(ai);

	/* Remember the port so a re-resolve on reconnect can reuse it. */
	rpc->port = port;

        return 0;
}

int
rpc_connect_async(struct rpc_context *rpc, const char *server, int port,
                  rpc_cb cb, void *private_data)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

        if (rpc->is_server_context) {
		rpc_set_error(rpc, "Can not connect on a server context");
                return -1;
        }

	if (rpc->fd != -1) {
		rpc_set_error(rpc, "Trying to connect while already connected");
		return -1;
	}

	if (rpc->is_udp != 0) {
		rpc_set_error(rpc, "Trying to connect on UDP socket");
		return -1;
	}

	rpc->auto_reconnect = 0;

#ifdef HAVE_RDMA
	rpc->is_rdma = rpc->wanted_transport == RPC_TRANSPORT_RDMA &&
		rpc->program == NFS_PROGRAM;
#ifdef HAVE_TLS
	if (rpc->is_rdma && (rpc->wanted_xprtsec == RPC_XPRTSEC_TLS ||
			     rpc->wanted_xprtsec == RPC_XPRTSEC_MTLS)) {
		rpc->is_rdma = 0;
		rpc_set_error(rpc, "xprtsec=tls/mtls is not supported with proto=rdma");
		return -1;
	}
#endif /* HAVE_TLS */
#endif /* HAVE_RDMA */

        if (rpc_set_sockaddr(rpc, server, port) != 0) {
                return -1;
        }

	rpc->connect_cb  = cb;
	rpc->connect_data = private_data;

	if (rpc_connect_sockaddr_async(rpc) != 0) {
		rpc->connect_cb = NULL;
		return -1;
	}

	return 0;
}

int
rpc_disconnect(struct rpc_context *rpc, const char *error)
{
	int reconnecting;

	assert(rpc->magic == RPC_CONTEXT_MAGIC);
	reconnecting = rpc->reconnect_due || rpc->connect_cb == reconnect_cb;
	rpc_nfs40_stop_renew(rpc);
	rpc->reconnect_due = 0;
	if (rpc->reconnect_write_fd != -1) {
		close(rpc->reconnect_write_fd);
		rpc->reconnect_write_fd = -1;
	}
	if (rpc->old_fd && rpc->old_fd != rpc->fd)
		close(rpc->old_fd);

#ifdef HAVE_RDMA
	rpc_rdma_teardown(rpc);
	rpc->is_rdma = 0;
#endif /* HAVE_RDMA */
	if (rpc->fd != -1) {
		close(rpc->fd);
		rpc->fd  = -1;
	}
	rpc->old_fd = 0;

	/* Do not re-disconnect if we are already disconnected */
	if (!rpc->is_connected) {
		if (reconnecting)
			rpc_error_all_pdus(rpc, error);
		/* but a connect still in flight must be cancelled */
		rpc_set_resiliency(rpc, 0, rpc->timeout, 0);
		maybe_call_connect_cb(rpc, RPC_STATUS_CANCEL);
		return 0;
	}

	/* Turn off resiliency */
	rpc_set_resiliency(rpc, 0, rpc->timeout, 0);

	rpc->is_connected = 0;

        /*
         * Whatever we were part way through reading belongs to the socket we
         * just closed. Only rpc_reconnect_requeue() reset this, so a plain
         * disconnect followed by a fresh connect resumed mid-record and ate
         * the new connection's first bytes as the tail of the old one.
         *
         * rpc->pdu is deliberately left alone here. When the disconnect comes
         * from inside a reply callback, which is what the mount sequence
         * does, rpc_read_from_socket() sees the connection change under it
         * and completes that pdu itself.
         */
        rpc->state = READ_RM;
        rpc->reading_call = 0;
        rpc->inpos = 0;
        rpc_free_all_fragments(rpc);

        if (!rpc->is_server_context) {
                rpc_error_all_pdus(rpc, error);
        }

        maybe_call_connect_cb(rpc, RPC_STATUS_CANCEL);
	return 0;
}

#ifdef HAVE_TLS
/*
 * During TCP reconnection (either server or client closes connection) for secure
 * transport we need to perform the TLS handshake. This is the callback function
 * called when a TLS handshake performed during reconnection completes.
 */
static void
reconnect_cb_tls(struct rpc_context *rpc, int status,
		 void *command_data, void *private_data)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	/* Must be called only for TLS transport */
	assert(rpc->use_tls);

	/* Cancelled, or the connection is already gone: nothing to restart */
	if (status == RPC_STATUS_CANCEL || !rpc->is_connected) {
		return;
	}

	/*
	 * Never carry on in the clear. We may be inside the probe's own
	 * completion or rpc_timeout_scan(), so do not requeue from here.
	 */
	if (status != RPC_STATUS_SUCCESS ||
	    rpc->tls_context.state != TLS_HANDSHAKE_COMPLETED) {
		RPC_LOG(rpc, 1, "reconnect_cb_tls: TLS handshake failed (status %d, "
			"state %d), restarting connection!",
			status, rpc->tls_context.state);

		rpc->is_connected = 0;
		if (rpc_reconnect_failed(rpc, ECONNABORTED) != 0 &&
		    rpc->fd != -1) {
			/* Not retrying. Nothing may be sent on this socket. */
			close(rpc->fd);
			rpc->fd  = -1;
		}
		return;
	}

	RPC_LOG(rpc, 2, "reconnect_cb_tls: TLS handshake completed successfully!");

#ifdef HAVE_NFS4_2
	rpc_nfs4_rebind_session(rpc);
#endif /* HAVE_NFS4_2 */
}
#endif

#ifdef HAVE_NFS4_2
/*
 * Result of rebinding the session to a reconnected socket. A failure here
 * means the session is gone for good, usually because the lease ran out
 * while we were disconnected. Drop it so that the COMPOUNDs behind it fail
 * with a session error rather than being sent into a session the server no
 * longer has.
 */
static void
bind_conn_cb(struct rpc_context *rpc, int status, void *command_data,
             void *private_data _U_)
{
	COMPOUND4res *res = command_data;

	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	if (status == RPC_STATUS_SUCCESS && res && res->status == NFS4_OK) {
		int i;

		for (i = 0; i < (int)res->resarray.resarray_len; i++) {
			nfs_resop4 *op = &res->resarray.resarray_val[i];

			if (op->resop == OP_BIND_CONN_TO_SESSION) {
				rpc->nfs4_cb_up = !!(op->nfs_resop4_u.opbindconntosession.BIND_CONN_TO_SESSION4res_u.bctsr_resok4.bctsr_dir & CDFS4_BACK);
			}
		}
		RPC_LOG(rpc, 2, "NFSv4 session rebound to the new connection");
		return;
	}

	RPC_LOG(rpc, 1, "BIND_CONN_TO_SESSION failed, the NFSv4 session is "
		"gone. The context has to be remounted.");
	nfs4_session_destroy(rpc);
}

/*
 * An NFSv4.1+ session belongs to the connection it was created on. The
 * session itself survives a reconnect, since the server holds it until the
 * lease expires, but the new connection is not associated with it yet and
 * every COMPOUND we are about to retransmit would come back
 * NFS4ERR_CONN_NOT_BOUND_TO_SESSION. Rebind before anything else goes out,
 * which is why the operation is queued at the head of the send queue.
 *
 * Called once the connection is ready to carry NFS, which with TLS means
 * after the handshake rather than after the TCP connect.
 */
static void
rpc_nfs4_rebind_session(struct rpc_context *rpc)
{
	if (!rpc_nfs4_session_is_valid(rpc)) {
		return;
	}
	rpc->nfs4_cb_up = 0;
	if (rpc_nfs4_bind_conn_to_session_task(rpc, bind_conn_cb,
					       NULL) != NULL) {
		return;
	}

	RPC_LOG(rpc, 1, "failed to rebind the NFSv4 session to the new "
		"connection. %s", rpc_get_error(rpc));
	nfs4_session_destroy(rpc);
	rpc_error_all_pdus(rpc, "RPC ERROR: Failed to rebind the NFSv4 "
			   "session to the reconnected socket");
}
#endif /* HAVE_NFS4_2 */

static void
reconnect_cb(struct rpc_context *rpc, int status, void *data,
             void *private_data)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	if (status == RPC_STATUS_CANCEL)
		return;
	if (status != RPC_STATUS_SUCCESS) {
		rpc_set_error(rpc, "Failed to reconnect async");
		rpc_reconnect_requeue(rpc);
		return;
	}

	rpc->is_connected = 1;
	rpc->connect_cb   = NULL;
	rpc->old_fd = 0;

#ifdef HAVE_TLS
	/*
	 * For secure NFS connections, we need to setup TLS session now.
	 * Rebinding an NFSv4 session has to wait until the handshake is done,
	 * so reconnect_cb_tls() does it in that case.
	 */
	RPC_LOG(rpc, 2, "reconnect_cb called with status %d", status);
	if (rpc->use_tls) {
		if (rpc_null_task_authtls(rpc, rpc->nfs_version,
					  reconnect_cb_tls, NULL) == NULL) {
			RPC_LOG(rpc, 1, "reconnect_cb: rpc_null_task_authtls() failed, "
				"restarting connection!");
			/*
			 * Force reconnect so that we can time the retries using
			 * the existing rpc->num_retries. Forcing reconnect also
			 * has the advantage that it sets up a fresh TCP connection
			 * in case the older connection had some issues preventing
			 * successful TLS handshake.
			 */
			if (rpc->fd != -1) {
				close(rpc->fd);
				rpc->fd  = -1;
			}
			rpc->is_connected = 0;
			rpc_reconnect_requeue(rpc);
			return;
		}
		return;
	}
#endif /* HAVE_TLS */

#ifdef HAVE_NFS4_2
	rpc_nfs4_rebind_session(rpc);
#endif /* HAVE_NFS4_2 */
}

/* Preserve the registered descriptor without polling a failed socket. */
static int
rpc_park_reconnect_fd(struct rpc_context *rpc)
{
#ifndef LIBNFS_NO_SOCKET_DUP2
	int pipefd[2];
	int fd, flags, error;

	if (rpc->no_dup2)
		return 0;
	fd = rpc_get_fd(rpc);
	flags = fcntl(fd, F_GETFD);
	if (flags == -1) {
		rpc_set_error(rpc, "Invalid reconnect descriptor: %s", strerror(errno));
		return -1;
	}
	if (pipe(pipefd) != 0) {
		rpc_set_error(rpc, "pipe() for reconnect delay failed: %s", strerror(errno));
		return -1;
	}
	if (fcntl(pipefd[1], F_SETFD, FD_CLOEXEC) == -1) {
		goto failed;
	}
	if (dup2(pipefd[0], fd) == -1) {
		RPC_LOG(rpc, 1, "dup2() onto fd %d failed: %s. Not polling "
			"it until the reconnect", fd, strerror(errno));
		close(pipefd[0]);
		close(pipefd[1]);
		rpc->no_dup2 = 1;
		return 0;
	}
	if (fcntl(fd, F_SETFD, flags) == -1) {
		goto failed;
	}
	close(pipefd[0]);
	rpc->fd = rpc->old_fd = fd;
	rpc->reconnect_write_fd = pipefd[1];
	return 0;

 failed:
	error = errno;
	close(pipefd[0]);
	close(pipefd[1]);
	rpc_set_error(rpc, "Failed to park reconnect descriptor: %s", strerror(error));
	return -1;
#else
	(void)rpc;
	return 0;
#endif
}

/* Retry only transport errors that can clear when the network returns.
 * Setup errors (bad interface, credentials, allocation, etc.) remain fatal. */
static int
rpc_reconnect_failed(struct rpc_context *rpc, int error)
{
	int retryable = 0;
	rpc->connect_cb = NULL;
	switch (error) {
#ifdef WIN32
	case WSAENETDOWN: case WSAENETUNREACH: case WSAEHOSTUNREACH:
	case WSAECONNREFUSED: case WSAECONNRESET: case WSAECONNABORTED:
	case WSAETIMEDOUT:
	case WSAEADDRNOTAVAIL:
#else
	case ENETDOWN: case ENETUNREACH: case EHOSTUNREACH:
	case ECONNREFUSED: case ECONNRESET: case ECONNABORTED: case ETIMEDOUT:
	case EADDRNOTAVAIL:
#endif
		retryable = 1;
	}
	if (retryable && rpc->auto_reconnect != 0 &&
	    (rpc->auto_reconnect < 0 || rpc->num_retries > 0)) {
		/* The RDMA epoll fd is already idle and stays registered */
		if (!rpc_is_rdma(rpc) && rpc_park_reconnect_fd(rpc) != 0)
			goto failed;
		rpc->reconnect_due = rpc_current_time() + 1000;
		RPC_LOG(rpc, 1, "Reconnect failed; retrying in 1000 ms: %s",
			rpc_get_error(rpc));
		return 0;
	}
 failed:
	rpc->reconnect_due = 0;
	if (rpc->reconnect_write_fd != -1) {
		close(rpc->reconnect_write_fd);
		rpc->reconnect_write_fd = -1;
	}
	rpc_error_all_pdus(rpc, "RPC ERROR: Failed to reconnect async");
	return -1;
}

/* Disconnect but do not error all PDUs, just move pdus in-flight back to the
 * outqueue and reconnect.
 */
static int
rpc_reconnect_requeue(struct rpc_context *rpc)
{
	struct rpc_pdu *pdu, *next;
	unsigned int i;

	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	if (rpc->auto_reconnect == 0) {
		RPC_LOG(rpc, 1, "reconnect is disabled");
		rpc_fail_reading_pdu(rpc, RPC_STATUS_ERROR,
				     "RPC ERROR: Failed to reconnect async");
		return rpc_reconnect_failed(rpc, 0);
	}

	if (rpc->is_connected) {
		rpc->num_retries = rpc->auto_reconnect;
	}

#ifdef HAVE_RDMA
	if (rpc->is_rdma) {
		rpc_rdma_teardown(rpc);
	} else
#endif /* HAVE_RDMA */
	{
		if (rpc->fd != -1) {
			rpc->old_fd = rpc->fd;
		}
		rpc->fd  = -1;
	}
	rpc->is_connected = 0;
#ifdef HAVE_TLS
	if (rpc->use_tls) {
		tls_reset_context(rpc);
	}
#endif /* HAVE_TLS */

	/*
	 * The run of bytes written so far belongs to the socket we just
	 * dropped, and it was cut short by the disconnect rather than by the
	 * peer's receive window. Discard it instead of letting it run on into
	 * the next connection and bias the average downwards.
	 */
	rpc->stats.last_write_bytes_before_eagain = 0;

	if (rpc->outqueue.head) {
		rpc->outqueue.head->out.num_done = 0;
	}

	rpc->inpos = 0;
	rpc->state = READ_RM;
	rpc->reading_call = 0;

        /*
         * Drop all fragments on reconnect
         */
        rpc_free_all_fragments(rpc);
        
	/* Socket is closed so we will not get any replies to any commands
	 * in flight. Move them all over from the waitpdu queue back to the
         * out queue.
	 */
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */
	/*
	 * Replies to the server's back channel calls belong to the connection
	 * the call came in on. The server sends the call again.
	 */
	for (pdu = rpc->outqueue.head; pdu; pdu = next) {
		next = pdu->next;
		if (pdu->discard_after_sending &&
		    rpc_remove_pdu_from_queue(&rpc->outqueue, pdu)) {
			rpc->stats.outqueue_len--;
			rpc_free_pdu(rpc, pdu);
		}
	}

	for (i = 0; i < rpc->num_hashes; i++) {
		struct rpc_queue *q = &rpc->waitpdu[i];
		for (pdu = q->head; pdu; pdu = next) {
			next = pdu->next;
			rpc_return_to_outqueue(rpc, pdu);
		}
		rpc_reset_queue(q);
	}
	rpc->waitpdu_len = 0;

       /*
        * If there's any half-read PDU, that needs to be restarted too.
        */
        if (rpc->pdu) {
                rpc_return_to_outqueue(rpc, rpc->pdu);
                rpc->pdu = NULL;
        }

#ifdef HAVE_NFS4_2
        nfs4_requeue_delayed(rpc);
#endif /* HAVE_NFS4_2 */

#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */

	if (rpc->auto_reconnect < 0 || rpc->num_retries > 0) {
		if (rpc->num_retries > 0)
			rpc->num_retries--;
		rpc->connect_cb  = reconnect_cb;
		RPC_LOG(rpc, 1, "reconnect initiated to %s",
			rpc->server ? rpc->server : "<last address>");
		/*
		 * Tell rpc_connect_sockaddr_async() to re-resolve the server
		 * name first, if the user asked for that behaviour.
		 */
		rpc->resolve_server = rpc->resolve_on_reconnect;
		if (rpc_connect_sockaddr_async(rpc) != 0) {
			return rpc_reconnect_failed(rpc, rpc->connect_errno);
		}
		INC_STATS(rpc, num_reconnects);
		return 0;
	}

	RPC_LOG(rpc, 1, "reconnect: all attempts failed.");
	rpc_error_all_pdus(rpc, "RPC ERROR: All attempts to reconnect failed.");
	return -1;
}


int
rpc_bind_udp(struct rpc_context *rpc, char *addr, int port)
{
	struct addrinfo *ai = NULL;
	char service[6];

	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	if (rpc->is_udp == 0) {
		rpc_set_error(rpc, "Cant not bind UDP. Not UDP context");
		return -1;
	}

	sprintf(service, "%d", port);
	if (getaddrinfo(addr, service, NULL, &ai) != 0) {
		rpc_set_error(rpc, "Invalid address:%s. "
			      "Can not resolv into IPv4/v6 structure.", addr);
		return -1;
 	}

	switch(ai->ai_family) {
	case AF_INET:
		rpc->fd = create_socket(ai->ai_family, SOCK_DGRAM, 0);
		if (rpc->fd == -1) {
			rpc_set_error(rpc, "Failed to create UDP socket: %s",
                                      strerror(errno));
			freeaddrinfo(ai);
			return -1;
		}

		if (bind(rpc->fd, (struct sockaddr *)ai->ai_addr,
                         sizeof(struct sockaddr_in)) != 0) {
			rpc_set_error(rpc, "Failed to bind to UDP socket: %s",
                                      strerror(errno));
			freeaddrinfo(ai);
			return -1;
		}
		break;
	default:
		rpc_set_error(rpc, "Can not handle UPD sockets of family %d "
                              "yet", ai->ai_family);
		freeaddrinfo(ai);
		return -1;
	}

	freeaddrinfo(ai);

	return 0;
}

/*
 * Some systems, such as macOS and the BSDs, reject an address length
 * longer than the address family's own, so do not pass them
 * sizeof(struct sockaddr_storage).
 */
socklen_t
rpc_sockaddr_len(const struct sockaddr_storage *ss)
{
	switch (ss->ss_family) {
#if !defined(PS3_PPU) && !defined(PS2_EE)
	case AF_INET6:
		return sizeof(struct sockaddr_in6);
#endif
	default:
		return sizeof(struct sockaddr_in);
	}
}

int
rpc_set_udp_destination(struct rpc_context *rpc, char *addr, int port,
                        int is_broadcast)
{
	struct addrinfo *ai = NULL;
	char service[6];

	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	if (rpc->is_udp == 0) {
		rpc_set_error(rpc, "Can not set destination sockaddr. Not UDP "
                              "context");
		return -1;
	}

	sprintf(service, "%d", port);
	if (getaddrinfo(addr, service, NULL, &ai) != 0) {
		rpc_set_error(rpc, "Invalid address:%s. "
			      "Can not resolv into IPv4/v6 structure.", addr);
		return -1;
 	}

	rpc->is_broadcast = is_broadcast;
	setsockopt(rpc->fd, SOL_SOCKET, SO_BROADCAST, (char *)&is_broadcast, sizeof(is_broadcast));

	memcpy(&rpc->udp_dest, ai->ai_addr, ai->ai_addrlen);
	freeaddrinfo(ai);

        if (!is_broadcast) {
                if (connect(rpc->fd, (struct sockaddr *)&rpc->udp_dest, rpc_sockaddr_len(&rpc->udp_dest)) != 0 && errno != EINPROGRESS) {
                        rpc_set_error(rpc, "connect() to UDP address failed. %s(%d)", strerror(errno), errno);
                        return -1;
                }
        }

	return 0;
}

struct sockaddr *
rpc_get_udp_src_sockaddr(struct rpc_context *rpc)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	return (struct sockaddr *)&rpc->udp_src;
}

#ifdef __linux__
struct sockaddr *
rpc_get_udp_dst_sockaddr(struct rpc_context *rpc)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	return (struct sockaddr *)&rpc->udp_dst;
}
#endif

int
rpc_queue_length(struct rpc_context *rpc)
{
	int i = 0;

	assert(rpc->magic == RPC_CONTEXT_MAGIC);

#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */
	/*
	 * outqueue_len replaces the open coded walk of rpc->outqueue, and
	 * unlike that walk it is read under the lock.
	 */
	i += rpc->stats.outqueue_len;
	i += rpc->waitpdu_len;
#ifdef HAVE_NFS4_2
        i += rpc->nfs4_delay_queue_len;
#endif
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->rpc_mutex);
        }
#endif /* HAVE_MULTITHREADING */

	return i;
}

int rpc_get_num_awaiting(struct rpc_context *rpc)
{
	return rpc->waitpdu_len;
}

void rpc_set_awaiting_limit(struct rpc_context *rpc, int limit)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	rpc->max_waitpdu_len = limit;
}

void
rpc_set_fd(struct rpc_context *rpc, int fd)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	rpc->fd = fd;
}

void
rpc_set_resolve_on_reconnect(struct rpc_context *rpc, int enabled)
{
	assert(rpc->magic == RPC_CONTEXT_MAGIC);

	rpc->resolve_on_reconnect = !!enabled;
}

int
rpc_is_udp_socket(struct rpc_context *rpc)
{
#ifdef WIN32
        char type = 0;
#else
        int type = 0;
#endif
        socklen_t len = sizeof(type);

        getsockopt(rpc->fd, SOL_SOCKET, SO_TYPE, &type, &len);
        return type == SOCK_DGRAM;
}
