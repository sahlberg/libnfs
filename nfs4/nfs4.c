/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2016 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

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

#ifdef PS2_EE
#include "ps2_compat.h"
#endif

#ifdef WIN32
#include <win32/win32_compat.h>
#else
#include <sys/stat.h>
#endif/*WIN32*/

#include <stdio.h>
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include "libnfs-zdr.h"
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-private.h"
#include "libnfs-raw-nfs4.h"

char *
nfsstat4_to_str(int error)
{
	switch (error) {
        case NFS4_OK: return "NFS4_OK"; break;
        case NFS4ERR_PERM: return "NFS4ERR_PERM"; break;
        case NFS4ERR_NOENT: return "NFS4ERR_NOENT"; break;
        case NFS4ERR_IO: return "NFS4ERR_IO"; break;
        case NFS4ERR_NXIO: return "NFS4ERR_NXIO"; break;
        case NFS4ERR_ACCESS: return "NFS4ERR_ACCESS"; break;
        case NFS4ERR_EXIST: return "NFS4ERR_EXIST"; break;
        case NFS4ERR_XDEV: return "NFS4ERR_XDEV"; break;
        case NFS4ERR_NOTDIR: return "NFS4ERR_NOTDIR"; break;
        case NFS4ERR_ISDIR: return "NFS4ERR_ISDIR"; break;
        case NFS4ERR_INVAL: return "NFS4ERR_INVAL"; break;
        case NFS4ERR_FBIG: return "NFS4ERR_FBIG"; break;
        case NFS4ERR_NOSPC: return "NFS4ERR_NOSPC"; break;
        case NFS4ERR_ROFS: return"NFS4ERR_ROFS"; break;
        case NFS4ERR_MLINK: return "NFS4ERR_MLINK"; break;
        case NFS4ERR_NAMETOOLONG: return "NFS4ERR_NAMETOOLONG"; break;
        case NFS4ERR_NOTEMPTY: return "NFS4ERR_NOTEMPTY"; break;
        case NFS4ERR_DQUOT: return "NFS4ERR_DQUOT"; break;
        case NFS4ERR_STALE: return "NFS4ERR_STALE"; break;
        case NFS4ERR_BADHANDLE: return "NFS4ERR_BADHANDLE"; break;
        case NFS4ERR_BAD_COOKIE: return "NFS4ERR_BAD_COOKIE"; break;
        case NFS4ERR_NOTSUPP: return "NFS4ERR_NOTSUPP"; break;
        case NFS4ERR_TOOSMALL: return "NFS4ERR_TOOSMALL"; break;
        case NFS4ERR_SERVERFAULT: return "NFS4ERR_SERVERFAULT"; break;
        case NFS4ERR_BADTYPE: return "NFS4ERR_BADTYPE"; break;
        case NFS4ERR_DELAY: return "NFS4ERR_DELAY"; break;
        case NFS4ERR_SAME: return "NFS4ERR_SAME"; break;
        case NFS4ERR_DENIED: return "NFS4ERR_DENIED"; break;
        case NFS4ERR_EXPIRED: return "NFS4ERR_EXPIRED"; break;
        case NFS4ERR_LOCKED: return "NFS4ERR_LOCKED"; break;
        case NFS4ERR_GRACE: return "NFS4ERR_GRACE"; break;
        case NFS4ERR_FHEXPIRED: return "NFS4ERR_FHEXPIRED"; break;
        case NFS4ERR_SHARE_DENIED: return "NFS4ERR_SHARE_DENIED"; break;
        case NFS4ERR_WRONGSEC: return "NFS4ERR_WRONGSEC"; break;
        case NFS4ERR_CLID_INUSE: return "NFS4ERR_CLID_INUSE"; break;
        case NFS4ERR_RESOURCE: return "NFS4ERR_RESOURCE"; break;
        case NFS4ERR_MOVED: return "NFS4ERR_MOVED"; break;
        case NFS4ERR_NOFILEHANDLE: return "NFS4ERR_NOFILEHANDLE"; break;
        case NFS4ERR_MINOR_VERS_MISMATCH:
                return "NFS4ERR_MINOR_VERS_MISMATCH"; break;
        case NFS4ERR_STALE_CLIENTID: return "NFS4ERR_STALE_CLIENTID"; break;
        case NFS4ERR_STALE_STATEID: return "NFS4ERR_STALE_STATEID"; break;
        case NFS4ERR_OLD_STATEID: return "NFS4ERR_OLD_STATEID"; break;
        case NFS4ERR_BAD_STATEID: return "NFS4ERR_BAD_STATEID"; break;
        case NFS4ERR_BAD_SEQID: return "NFS4ERR_BAD_SEQID"; break;
        case NFS4ERR_NOT_SAME: return "NFS4ERR_NOT_SAME"; break;
        case NFS4ERR_LOCK_RANGE: return "NFS4ERR_LOCK_RANGE"; break;
        case NFS4ERR_SYMLINK: return "NFS4ERR_SYMLINK"; break;
        case NFS4ERR_RESTOREFH: return "NFS4ERR_RESTOREFH"; break;
        case NFS4ERR_LEASE_MOVED: return "NFS4ERR_LEASE_MOVED"; break;
        case NFS4ERR_ATTRNOTSUPP: return "NFS4ERR_ATTRNOTSUPP"; break;
        case NFS4ERR_NO_GRACE: return "NFS4ERR_NO_GRACE"; break;
        case NFS4ERR_RECLAIM_BAD: return "NFS4ERR_RECLAIM_BAD"; break;
        case NFS4ERR_RECLAIM_CONFLICT: return "NFS4ERR_RECLAIM_CONFLICT"; break;
        case NFS4ERR_BADZDR: return "NFS4ERR_BADZDR"; break;
        case NFS4ERR_LOCKS_HELD: return "NFS4ERR_LOCKS_HELD"; break;
        case NFS4ERR_OPENMODE: return "NFS4ERR_OPENMODE"; break;
        case NFS4ERR_BADOWNER: return "NFS4ERR_BADOWNER"; break;
        case NFS4ERR_BADCHAR: return "NFS4ERR_BADCHAR"; break;
        case NFS4ERR_BADNAME: return "NFS4ERR_BADNAME"; break;
        case NFS4ERR_BAD_RANGE: return "NFS4ERR_BAD_RANGE"; break;
        case NFS4ERR_LOCK_NOTSUPP: return "NFS4ERR_LOCK_NOTSUPP"; break;
        case NFS4ERR_OP_ILLEGAL: return "NFS4ERR_OP_ILLEGAL"; break;
        case NFS4ERR_DEADLOCK: return "NFS4ERR_DEADLOCK"; break;
        case NFS4ERR_FILE_OPEN: return "NFS4ERR_FILE_OPEN"; break;
        case NFS4ERR_ADMIN_REVOKED: return "NFS4ERR_ADMIN_REVOKED"; break;
        case NFS4ERR_CB_PATH_DOWN: return "NFS4ERR_CB_PATH_DOWN"; break;
        /* NFSv4.1 (RFC 8881) and NFSv4.2 (RFC 7862) */
        case NFS4ERR_BADIOMODE: return "NFS4ERR_BADIOMODE"; break;
        case NFS4ERR_BADLAYOUT: return "NFS4ERR_BADLAYOUT"; break;
        case NFS4ERR_BAD_SESSION_DIGEST:
                return "NFS4ERR_BAD_SESSION_DIGEST"; break;
        case NFS4ERR_BADSESSION: return "NFS4ERR_BADSESSION"; break;
        case NFS4ERR_BADSLOT: return "NFS4ERR_BADSLOT"; break;
        case NFS4ERR_COMPLETE_ALREADY:
                return "NFS4ERR_COMPLETE_ALREADY"; break;
        case NFS4ERR_CONN_NOT_BOUND_TO_SESSION:
                return "NFS4ERR_CONN_NOT_BOUND_TO_SESSION"; break;
        case NFS4ERR_DELEG_ALREADY_WANTED:
                return "NFS4ERR_DELEG_ALREADY_WANTED"; break;
        case NFS4ERR_BACK_CHAN_BUSY: return "NFS4ERR_BACK_CHAN_BUSY"; break;
        case NFS4ERR_LAYOUTTRYLATER: return "NFS4ERR_LAYOUTTRYLATER"; break;
        case NFS4ERR_LAYOUTUNAVAILABLE:
                return "NFS4ERR_LAYOUTUNAVAILABLE"; break;
        case NFS4ERR_NOMATCHING_LAYOUT:
                return "NFS4ERR_NOMATCHING_LAYOUT"; break;
        case NFS4ERR_RECALLCONFLICT: return "NFS4ERR_RECALLCONFLICT"; break;
        case NFS4ERR_UNKNOWN_LAYOUTTYPE:
                return "NFS4ERR_UNKNOWN_LAYOUTTYPE"; break;
        case NFS4ERR_SEQ_MISORDERED: return "NFS4ERR_SEQ_MISORDERED"; break;
        case NFS4ERR_SEQUENCE_POS: return "NFS4ERR_SEQUENCE_POS"; break;
        case NFS4ERR_REQ_TOO_BIG: return "NFS4ERR_REQ_TOO_BIG"; break;
        case NFS4ERR_REP_TOO_BIG: return "NFS4ERR_REP_TOO_BIG"; break;
        case NFS4ERR_REP_TOO_BIG_TO_CACHE:
                return "NFS4ERR_REP_TOO_BIG_TO_CACHE"; break;
        case NFS4ERR_RETRY_UNCACHED_REP:
                return "NFS4ERR_RETRY_UNCACHED_REP"; break;
        case NFS4ERR_UNSAFE_COMPOUND: return "NFS4ERR_UNSAFE_COMPOUND"; break;
        case NFS4ERR_TOO_MANY_OPS: return "NFS4ERR_TOO_MANY_OPS"; break;
        case NFS4ERR_OP_NOT_IN_SESSION:
                return "NFS4ERR_OP_NOT_IN_SESSION"; break;
        case NFS4ERR_HASH_ALG_UNSUPP: return "NFS4ERR_HASH_ALG_UNSUPP"; break;
        case NFS4ERR_CLIENTID_BUSY: return "NFS4ERR_CLIENTID_BUSY"; break;
        case NFS4ERR_PNFS_IO_HOLE: return "NFS4ERR_PNFS_IO_HOLE"; break;
        case NFS4ERR_SEQ_FALSE_RETRY: return "NFS4ERR_SEQ_FALSE_RETRY"; break;
        case NFS4ERR_BAD_HIGH_SLOT: return "NFS4ERR_BAD_HIGH_SLOT"; break;
        case NFS4ERR_DEADSESSION: return "NFS4ERR_DEADSESSION"; break;
        case NFS4ERR_ENCR_ALG_UNSUPP: return "NFS4ERR_ENCR_ALG_UNSUPP"; break;
        case NFS4ERR_PNFS_NO_LAYOUT: return "NFS4ERR_PNFS_NO_LAYOUT"; break;
        case NFS4ERR_NOT_ONLY_OP: return "NFS4ERR_NOT_ONLY_OP"; break;
        case NFS4ERR_WRONG_CRED: return "NFS4ERR_WRONG_CRED"; break;
        case NFS4ERR_WRONG_TYPE: return "NFS4ERR_WRONG_TYPE"; break;
        case NFS4ERR_DIRDELEG_UNAVAIL:
                return "NFS4ERR_DIRDELEG_UNAVAIL"; break;
        case NFS4ERR_REJECT_DELEG: return "NFS4ERR_REJECT_DELEG"; break;
        case NFS4ERR_RETURNCONFLICT: return "NFS4ERR_RETURNCONFLICT"; break;
        case NFS4ERR_DELEG_REVOKED: return "NFS4ERR_DELEG_REVOKED"; break;
        case NFS4ERR_PARTNER_NOTSUPP: return "NFS4ERR_PARTNER_NOTSUPP"; break;
        case NFS4ERR_PARTNER_NO_AUTH: return "NFS4ERR_PARTNER_NO_AUTH"; break;
        case NFS4ERR_UNION_NOTSUPP: return "NFS4ERR_UNION_NOTSUPP"; break;
        case NFS4ERR_OFFLOAD_DENIED: return "NFS4ERR_OFFLOAD_DENIED"; break;
        case NFS4ERR_WRONG_LFS: return "NFS4ERR_WRONG_LFS"; break;
        case NFS4ERR_BADLABEL: return "NFS4ERR_BADLABEL"; break;
        case NFS4ERR_OFFLOAD_NO_REQS: return "NFS4ERR_OFFLOAD_NO_REQS"; break;
	};
	return "unknown nfsv4 error";
}

int
nfsstat4_to_errno(int error)
{
	switch (error) {
        case NFS4_OK: return 0;
        case NFS4ERR_PERM: return -EPERM;
        case NFS4ERR_NOENT: return -ENOENT ;
        case NFS4ERR_IO: return -EIO;
        case NFS4ERR_NXIO: return -ENXIO;
        case NFS4ERR_ACCESS: return -EACCES ;
        case NFS4ERR_EXIST: return -EEXIST;
        case NFS4ERR_XDEV: return -EXDEV;
        case NFS4ERR_NOTDIR: return -ENOTDIR ;
        case NFS4ERR_ISDIR: return -EISDIR ;
        case NFS4ERR_INVAL: return -EINVAL;
        case NFS4ERR_FBIG: return -EFBIG;
        case NFS4ERR_NOSPC: return -ENOSPC;
        case NFS4ERR_ROFS: return -EROFS;
        case NFS4ERR_MLINK: return -EMLINK;
        case NFS4ERR_NAMETOOLONG: return -ENAMETOOLONG;
        case NFS4ERR_NOTEMPTY: return -ENOTEMPTY;
        case NFS4ERR_DQUOT: return -ERANGE;
        case NFS4ERR_STALE: return -ESTALE;
        case NFS4ERR_BADHANDLE: return -EINVAL;
        case NFS4ERR_BAD_COOKIE: return -EINVAL;
        /*
         * The server understood the operation and does not implement
         * it, which is exactly ENOTSUP. EINVAL said the arguments were
         * wrong instead, and contradicted what the NFSv4.2 and named
         * attribute calls document they return for an unsupporting
         * server.
         */
        case NFS4ERR_NOTSUPP: return -ENOTSUP;
        case NFS4ERR_TOOSMALL: return -EIO;
        case NFS4ERR_SERVERFAULT: return -EIO;
        case NFS4ERR_BADTYPE: return -EINVAL;
        case NFS4ERR_DELAY: return -EIO;
        case NFS4ERR_SAME: return -EIO;
        case NFS4ERR_DENIED: return -EIO;
        case NFS4ERR_EXPIRED: return -EAGAIN;
        case NFS4ERR_LOCKED: return -EIO;
        case NFS4ERR_GRACE: return -EIO;
        case NFS4ERR_FHEXPIRED: return -EAGAIN;
        case NFS4ERR_SHARE_DENIED: return -EIO;
        case NFS4ERR_WRONGSEC: return -EIO;
        case NFS4ERR_CLID_INUSE: return -EIO;
        case NFS4ERR_RESOURCE: return -EIO;
        case NFS4ERR_MOVED: return -EIO;
        case NFS4ERR_NOFILEHANDLE: return -EIO;
        case NFS4ERR_MINOR_VERS_MISMATCH: return -EIO;
        case NFS4ERR_STALE_CLIENTID: return -EIO;
        case NFS4ERR_STALE_STATEID: return -EIO;
        case NFS4ERR_OLD_STATEID: return -EIO;
        case NFS4ERR_BAD_STATEID: return -EINVAL;
        case NFS4ERR_BAD_SEQID: return -EINVAL;
        case NFS4ERR_NOT_SAME: return -EIO;
        case NFS4ERR_LOCK_RANGE: return -EIO;
        case NFS4ERR_SYMLINK: return -EIO;
        case NFS4ERR_RESTOREFH: return -EIO;
        case NFS4ERR_ATTRNOTSUPP: return -EINVAL;
        case NFS4ERR_NO_GRACE: return -EIO;
        case NFS4ERR_RECLAIM_BAD: return -EIO;
        case NFS4ERR_RECLAIM_CONFLICT: return -EIO;
        case NFS4ERR_BADZDR: return -EINVAL;
        case NFS4ERR_LOCKS_HELD: return -EIO;
        case NFS4ERR_OPENMODE: return -EIO;
        case NFS4ERR_BADOWNER: return -EINVAL;
        case NFS4ERR_BADCHAR: return -EINVAL;
        case NFS4ERR_BADNAME: return -EINVAL;
        case NFS4ERR_BAD_RANGE: return -EINVAL;
        case NFS4ERR_LOCK_NOTSUPP: return -EINVAL;
        case NFS4ERR_OP_ILLEGAL: return -EIO;
        case NFS4ERR_DEADLOCK: return -EIO;
        case NFS4ERR_FILE_OPEN: return -EIO;
        case NFS4ERR_ADMIN_REVOKED: return -EIO;
        case NFS4ERR_CB_PATH_DOWN: return -EIO;
        /* NFSv4.1 (RFC 8881) and NFSv4.2 (RFC 7862) */
        case NFS4ERR_BADIOMODE: return -EINVAL;
        case NFS4ERR_BADLAYOUT: return -EINVAL;
        case NFS4ERR_BAD_SESSION_DIGEST: return -ENOTCONN;
        case NFS4ERR_BADSESSION: return -ENOTCONN;
        case NFS4ERR_BADSLOT: return -EIO;
        case NFS4ERR_COMPLETE_ALREADY: return -EIO;
        case NFS4ERR_CONN_NOT_BOUND_TO_SESSION: return -ENOTCONN;
        case NFS4ERR_DELEG_ALREADY_WANTED: return -EALREADY;
        case NFS4ERR_BACK_CHAN_BUSY: return -EBUSY;
        case NFS4ERR_LAYOUTTRYLATER: return -EAGAIN;
        case NFS4ERR_LAYOUTUNAVAILABLE: return -ENOTSUP;
        case NFS4ERR_NOMATCHING_LAYOUT: return -ENOENT;
        case NFS4ERR_RECALLCONFLICT: return -EAGAIN;
        case NFS4ERR_UNKNOWN_LAYOUTTYPE: return -ENOTSUP;
        case NFS4ERR_SEQ_MISORDERED: return -EIO;
        case NFS4ERR_SEQUENCE_POS: return -EIO;
        case NFS4ERR_REQ_TOO_BIG: return -EFBIG;
        case NFS4ERR_REP_TOO_BIG: return -EFBIG;
        case NFS4ERR_REP_TOO_BIG_TO_CACHE: return -EFBIG;
        case NFS4ERR_RETRY_UNCACHED_REP: return -EIO;
        case NFS4ERR_UNSAFE_COMPOUND: return -EIO;
        case NFS4ERR_TOO_MANY_OPS: return -E2BIG;
        case NFS4ERR_OP_NOT_IN_SESSION: return -EIO;
        case NFS4ERR_HASH_ALG_UNSUPP: return -ENOTSUP;
        case NFS4ERR_CLIENTID_BUSY: return -EBUSY;
        case NFS4ERR_PNFS_IO_HOLE: return -EIO;
        case NFS4ERR_SEQ_FALSE_RETRY: return -EIO;
        case NFS4ERR_BAD_HIGH_SLOT: return -EIO;
        case NFS4ERR_DEADSESSION: return -ENOTCONN;
        case NFS4ERR_ENCR_ALG_UNSUPP: return -ENOTSUP;
        case NFS4ERR_PNFS_NO_LAYOUT: return -EIO;
        case NFS4ERR_NOT_ONLY_OP: return -EIO;
        case NFS4ERR_WRONG_CRED: return -EPERM;
        case NFS4ERR_WRONG_TYPE: return -EINVAL;
        case NFS4ERR_DIRDELEG_UNAVAIL: return -ENOTSUP;
        case NFS4ERR_REJECT_DELEG: return -EIO;
        case NFS4ERR_RETURNCONFLICT: return -EAGAIN;
        case NFS4ERR_DELEG_REVOKED: return -EIO;
        case NFS4ERR_PARTNER_NOTSUPP: return -ENOTSUP;
        case NFS4ERR_PARTNER_NO_AUTH: return -EPERM;
        case NFS4ERR_UNION_NOTSUPP: return -ENOTSUP;
        case NFS4ERR_OFFLOAD_DENIED: return -EPERM;
        case NFS4ERR_WRONG_LFS: return -EINVAL;
        case NFS4ERR_BADLABEL: return -EINVAL;
        case NFS4ERR_OFFLOAD_NO_REQS: return -ENOTSUP;
	};
	return -ERANGE;
}

#ifdef HAVE_NFS4_2
/*
 * NFSv4.1+ session slots.
 *
 * Every COMPOUND past the bootstrap leads with SEQUENCE, which names a slot
 * and a sequence id within that slot. RFC 8881 2.10.6.1 allows only one
 * request at a time per slot: the server keys its reply cache on the pair, so
 * a second request sent on a busy slot is either taken for a retransmit of
 * the first or rejected with NFS4ERR_SEQ_MISORDERED. The number of slots the
 * session was granted is therefore also the number of COMPOUNDs that may be
 * in flight at once.
 *
 * A slot is taken as the COMPOUND is written to the socket, not when it was
 * built, so that an application can queue up as many requests as it likes and
 * only the number on the wire is bounded. It is given back by rpc_free_pdu()
 * when that COMPOUND is finished with, however it finished, that being the
 * one place every pdu passes through.
 */
void
nfs4_session_mutex_init(struct rpc_context *rpc)
{
#ifdef HAVE_MULTITHREADING
        nfs_mt_mutex_init(&rpc->nfs4_slot_mutex);
#endif /* HAVE_MULTITHREADING */
        (void)rpc;
}

void
nfs4_session_mutex_destroy(struct rpc_context *rpc)
{
#ifdef HAVE_MULTITHREADING
        nfs_mt_mutex_destroy(&rpc->nfs4_slot_mutex);
#endif /* HAVE_MULTITHREADING */
        (void)rpc;
}

/*
 * The slot table has a lock of its own rather than sharing rpc_mutex, because
 * slots are taken and released from inside regions that already hold
 * rpc_mutex and that mutex is not recursive. Nothing under this lock reaches
 * for rpc_mutex, so the two cannot deadlock against each other.
 */
static void
nfs4_session_lock(struct rpc_context *rpc)
{
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->nfs4_slot_mutex);
        }
#endif /* HAVE_MULTITHREADING */
        (void)rpc;
}

static void
nfs4_session_unlock(struct rpc_context *rpc)
{
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->nfs4_slot_mutex);
        }
#endif /* HAVE_MULTITHREADING */
        (void)rpc;
}

int
nfs4_session_init(struct rpc_context *rpc, const char *sessionid,
                  uint32_t slot_count)
{
        struct nfs4_slot *slots;

        if (slot_count < 1) {
                return -1;
        }
        if (slot_count > NFS4_MAX_SLOTS) {
                slot_count = NFS4_MAX_SLOTS;
        }

        slots = calloc(slot_count, sizeof(struct nfs4_slot));
        if (slots == NULL) {
                return -1;
        }

        nfs4_session_lock(rpc);
        free(rpc->nfs4_slots);
        memcpy(rpc->nfs4_sessionid, sessionid, sizeof(sessionid4));
        rpc->nfs4_slots = slots;
        rpc->nfs4_slot_count = slot_count;
        rpc->nfs4_slots_in_use = 0;
        rpc->nfs4_slot_hint = 0;
        rpc->nfs4_renew_due = rpc_current_time() + NFS4_SESSION_RENEW_MSECS;
        rpc->nfs4_session_valid = 1;
        nfs4_session_unlock(rpc);
        nfs4_cb_reset(rpc);

        return 0;
}

void
nfs4_session_destroy(struct rpc_context *rpc)
{
        nfs4_session_lock(rpc);
        rpc->nfs4_session_valid = 0;
        rpc->nfs4_slot_count = 0;
        rpc->nfs4_slots_in_use = 0;
        free(rpc->nfs4_slots);
        rpc->nfs4_slots = NULL;
        nfs4_session_unlock(rpc);
        nfs4_cb_reset(rpc);
}

/*
 * Take a free slot and advance its sequence id. Returns -1 when every slot is
 * busy, i.e. when the application already has as many COMPOUNDs outstanding
 * as the session can carry.
 */
static int
nfs4_session_get_slot(struct rpc_context *rpc, SEQUENCE4args *sargs,
                      uint32_t *slotid, int cachethis)
{
        uint32_t i = 0, n;

        nfs4_session_lock(rpc);
        if (!rpc->nfs4_session_valid) {
                nfs4_session_unlock(rpc);
                return -1;
        }
        if (rpc->nfs4_slots_in_use >= rpc->nfs4_slot_count) {
                nfs4_session_unlock(rpc);
                return -1;
        }
        /*
         * Start where the last search left off. Slots are taken and released
         * in roughly the order requests are issued, so the next free one is
         * almost always the next one along and this finds it immediately
         * rather than rescanning the busy run from the start every time.
         */
        for (n = 0; n < rpc->nfs4_slot_count; n++) {
                i = (rpc->nfs4_slot_hint + n) % rpc->nfs4_slot_count;
                if (!rpc->nfs4_slots[i].in_use) {
                        break;
                }
        }
        assert(n < rpc->nfs4_slot_count);
        rpc->nfs4_slot_hint = (i + 1) % rpc->nfs4_slot_count;
        rpc->nfs4_slots[i].in_use = 1;
        rpc->nfs4_slots_in_use++;
        /*
         * The first request on a slot uses sequence id 1 and each new request
         * on it advances by one, so that the server can tell a fresh request
         * from a retransmit of the previous one.
         */
        rpc->nfs4_slots[i].seqid++;

        memcpy(sargs->sa_sessionid, rpc->nfs4_sessionid, sizeof(sessionid4));
        sargs->sa_sequenceid = rpc->nfs4_slots[i].seqid;
        sargs->sa_slotid = i;
        sargs->sa_highest_slotid = rpc->nfs4_slot_count - 1;
        sargs->sa_cachethis = cachethis;
        nfs4_session_unlock(rpc);

        *slotid = i;
        return 0;
}

/*
 * Give a slot back. rollback is for a COMPOUND that was abandoned before it
 * could be queued for sending, or that the server refused at SEQUENCE: the
 * server never used that sequence id, so leaving it consumed would put a gap
 * in the slot that the next request there is rejected for.
 */
void
nfs4_session_put_slot(struct rpc_context *rpc, uint32_t slotid, int rollback)
{
        nfs4_session_lock(rpc);
        if (rpc->nfs4_slots && slotid < rpc->nfs4_slot_count) {
                if (rollback && rpc->nfs4_slots[slotid].seqid > 0) {
                        rpc->nfs4_slots[slotid].seqid--;
                }
                if (rpc->nfs4_slots[slotid].in_use) {
                        rpc->nfs4_slots[slotid].in_use = 0;
                        rpc->nfs4_slots_in_use--;
                }
        }
        nfs4_session_unlock(rpc);
}

/* Attributes of at most 16 bytes, and the names of the owner and the group. */
static const uint32_t nfs4_small_attributes[2] = {
        (1u << FATTR4_TYPE |
         1u << FATTR4_CHANGE |
         1u << FATTR4_SIZE |
         1u << FATTR4_FSID |
         1u << FATTR4_FILEID),
        (1u << (FATTR4_MODE - 32) |
         1u << (FATTR4_NUMLINKS - 32) |
         1u << (FATTR4_OWNER - 32) |
         1u << (FATTR4_OWNER_GROUP - 32) |
         1u << (FATTR4_RAWDEV - 32) |
         1u << (FATTR4_SPACE_USED - 32) |
         1u << (FATTR4_TIME_ACCESS - 32) |
         1u << (FATTR4_TIME_CREATE - 32) |
         1u << (FATTR4_TIME_METADATA - 32) |
         1u << (FATTR4_TIME_MODIFY - 32) |
         1u << (FATTR4_MOUNTED_ON_FILEID - 32))
};

/* The most the reply to a GETATTR takes, or 0 if it can be large. */
static uint32_t
nfs4_max_getattr_reply(const bitmap4 *attrs)
{
        uint32_t i, bits, size = 28;

        for (i = 0; i < attrs->bitmap4_len; i++) {
                bits = attrs->bitmap4_val[i];
                if (bits & ~(i < 2 ? nfs4_small_attributes[i] : 0)) {
                        return 0;
                }
                for (; bits; bits &= bits - 1) {
                        size += 16;
                }
        }
        /* A name has up to 128 bytes, after its length. */
        if (attrs->bitmap4_len > 1) {
                bits = attrs->bitmap4_val[1];
                if (bits & (1u << (FATTR4_OWNER - 32))) {
                        size += 116;
                }
                if (bits & (1u << (FATTR4_OWNER_GROUP - 32))) {
                        size += 116;
                }
        }
        return size;
}

/*
 * The most the reply to an operation takes as XDR, with the number of the
 * operation and its status, or 0 if it can be large.
 */
static uint32_t
nfs4_max_reply(const nfs_argop4 *op)
{
        switch (op->argop) {
        case OP_LOOKUP:
        case OP_PUTFH:
        case OP_PUTROOTFH:
        case OP_SAVEFH:
                return 8;
        case OP_ACCESS:
        case OP_COMMIT:
                return 16;
        case OP_CLOSE:
        case OP_LOCKU:
        case OP_SETATTR:
                return 24;
        case OP_LINK:
        case OP_REMOVE:
                return 28;
        case OP_CREATE:
        case OP_SEQUENCE:
                return 44;
        case OP_RENAME:
                return 48;
        case OP_GETFH:
                return 140;
        case OP_OPEN:
                /* With a delegation, and a name of 128 bytes in it. */
                return 244;
        case OP_LOCK:
                /* Denied, with the owner of the other lock. */
                return 1064;
        case OP_GETATTR:
                return nfs4_max_getattr_reply(
                        &op->nfs_argop4_u.opgetattr.attr_request);
        default:
                return 0;
        }
}

/*
 * Whether to ask the server to keep the reply to a COMPOUND, so that it can
 * answer a retransmission of it. Otherwise it answers that one with
 * NFS4ERR_RETRY_UNCACHED_REP, and a call whose reply was lost with the
 * connection fails although it has taken effect.
 *
 * This is for the operations that can not simply be sent again. A server
 * refuses a COMPOUND with NFS4ERR_REP_TOO_BIG_TO_CACHE if its reply is larger
 * than what it keeps, so the whole reply has to fit.
 */
static int
nfs4_want_cached_reply(struct rpc_context *rpc,
                       const struct COMPOUND4args *args)
{
        /* The RPC header, with a verifier of 400 bytes, and the COMPOUND's. */
        uint64_t size = 512 + (uint64_t)args->tag.utf8string_len;
        uint32_t i, max;
        int want = 0;

        for (i = 0; i < args->argarray.argarray_len; i++) {
                const nfs_argop4 *op = &args->argarray.argarray_val[i];

                max = nfs4_max_reply(op);
                if (max == 0) {
                        return 0;
                }
                size += max;
                switch (op->argop) {
                case OP_CLOSE:
                case OP_CREATE:
                case OP_LINK:
                case OP_LOCK:
                case OP_LOCKU:
                case OP_OPEN:
                case OP_REMOVE:
                case OP_RENAME:
                case OP_SETATTR:
                        want = 1;
                        break;
                default:
                        break;
                }
        }
        return want && size <= rpc->nfs4_max_cached;
}

/*
 * Note where the leading SEQUENCE of a COMPOUND is going to land in the
 * encoded buffer, and mark the pdu as needing a slot. Called before the args
 * are encoded. A COMPOUND without a leading SEQUENCE, which is any of the
 * bootstrap ones and every NFSv4.0 COMPOUND, is left alone.
 *
 * The slot itself is not taken here. Taking one at encode time would cap how
 * many requests an application may have outstanding at the number of slots
 * the session was granted, which for libnfs is the wrong trade: submission
 * should stay unbounded and the slot count should only bound how many
 * COMPOUNDs are on the wire at once. So the slot is taken later, by
 * nfs4_pdu_take_slot() as the pdu is written, and everything behind it simply
 * waits in the send queue.
 */
static int
nfs4_pdu_note_sequence(struct rpc_context *rpc, struct rpc_pdu *pdu,
                       struct COMPOUND4args *args, uint32_t start)
{
        if (args->argarray.argarray_len < 1 ||
            args->argarray.argarray_val[0].argop != OP_SEQUENCE) {
                return 0;
        }
        pdu->nfs4_cachethis = nfs4_want_cached_reply(rpc, args);

        /*
         * With Kerberos integrity or privacy the payload is signed or wrapped
         * once it has been marshalled, so it cannot be touched again
         * afterwards. There the slot has to be taken now and stamped into the
         * args before they are encoded, which does put a request back under
         * the old ceiling of one outstanding COMPOUND per slot. Plain AUTH_SYS
         * and AUTH_TLS, which is everything else, take theirs at send time.
         */
#ifdef HAVE_LIBKRB5
        if (rpc->sec == RPC_SEC_KRB5I || rpc->sec == RPC_SEC_KRB5P) {
                uint32_t slotid;

                if (nfs4_session_get_slot(rpc,
                        &args->argarray.argarray_val[0].nfs_argop4_u.opsequence,
                        &slotid, pdu->nfs4_cachethis) < 0) {
                        rpc_set_error(rpc, "NFSv4.2 session has no free slot. "
                                      "All %d are in use by requests that have "
                                      "not completed yet.",
                                      rpc->nfs4_slot_count);
                        return -1;
                }
                pdu->nfs4_slot = slotid;
                pdu->nfs4_slot_held = 1;
                rpc->nfs4_renew_due = rpc_current_time() +
                        NFS4_SESSION_RENEW_MSECS;
                return 0;
        }
#endif /* HAVE_LIBKRB5 */

        /*
         * COMPOUND4args is a tag, a minor version and the operation array,
         * and the first operation here is the SEQUENCE whose args we want to
         * come back to. Everything ahead of those args is fixed width, so
         * their offset can be counted out: the tag's length word and its
         * padded contents, the minor version, the operation count and the
         * opcode itself.
         */
        pdu->nfs4_seq_pos = start + 4 +
                ((args->tag.utf8string_len + 3) & ~3u) + 4 + 4 + 4;
        pdu->nfs4_needs_slot = 1;

        return 0;
}

/*
 * Take a slot for a pdu that is about to be written, and stamp the slot id
 * and its sequence id into the SEQUENCE that was encoded earlier. Returns -1
 * when every slot is busy, which means the caller should leave this pdu
 * queued and come back to it once one frees up.
 */
int
nfs4_pdu_take_slot(struct rpc_context *rpc, struct rpc_pdu *pdu)
{
        SEQUENCE4args sargs;
        uint32_t slotid, pos;

        if (!pdu->nfs4_needs_slot || pdu->nfs4_slot_held) {
                return 0;
        }

        memset(&sargs, 0, sizeof(sargs));
        if (nfs4_session_get_slot(rpc, &sargs, &slotid,
                                  pdu->nfs4_cachethis) < 0) {
                return -1;
        }

        /*
         * Rewrite SEQUENCE4args where it already sits. The encode buffer is
         * what the socket writes from and the record is fixed width up to
         * this point, so seeking back and re-encoding just these args
         * disturbs nothing else.
         */
        pos = zdr_getpos(&pdu->zdr);
        assert(pdu->nfs4_seq_pos < pos);
        zdr_setpos(&pdu->zdr, pdu->nfs4_seq_pos);
        /*
         * Cannot fail: these are fixed width fields being written back over
         * the ones already encoded at this position, so there is nothing to
         * grow the buffer for.
         */
        (void)zdr_SEQUENCE4args(&pdu->zdr, &sargs);
        assert(zdr_getpos(&pdu->zdr) <= pos);
        zdr_setpos(&pdu->zdr, pos);

        pdu->nfs4_slot = slotid;
        pdu->nfs4_slot_held = 1;

        /*
         * Any SEQUENCE renews the lease, so a connection that is being used
         * never needs a renewal of its own.
         */
        rpc->nfs4_renew_due = rpc_current_time() + NFS4_SESSION_RENEW_MSECS;

        return 0;
}

/* A SEQUENCE error leaves the server's slot as it was (RFC 8881 2.10.6.1.2) */
void
nfs4_pdu_sequence_refused(struct rpc_pdu *pdu, const COMPOUND4res *res)
{
        /* SEQUENCE leads, so a failure with no second result is its own. */
        if (pdu->nfs4_slot_held && !pdu->is_retransmitted && res &&
            res->status != NFS4_OK && res->status != NFS4ERR_SEQ_FALSE_RETRY &&
            res->resarray.resarray_len < 2) {
                pdu->nfs4_slot_sent = 0;
        }
}

/*
 * Whether a COMPOUND that needs a slot could be sent right now. The send path
 * asks this before requesting POLLOUT, so that a full slot table parks the
 * writer instead of spinning on a socket it must not write to yet.
 */
int
nfs4_session_has_free_slot(struct rpc_context *rpc)
{
        int free_slot;

        nfs4_session_lock(rpc);
        free_slot = !rpc->nfs4_session_valid ||
                rpc->nfs4_slots_in_use < rpc->nfs4_slot_count;
        nfs4_session_unlock(rpc);

        return free_slot;
}

/* RFC 8881 15.1.1.3: replay only if no state-changing op has succeeded. */
static void
nfs4_pdu_note_delay(struct rpc_pdu *pdu, const COMPOUND4args *args)
{
        uint32_t i;

        if (!pdu->nfs4_needs_slot) {
                return;
        }
        for (i = 0; i < args->argarray.argarray_len; i++) {
                pdu->nfs4_delay_maxres = i + 1;
                switch (args->argarray.argarray_val[i].argop) {
                case OP_SEQUENCE:
                case OP_PUTFH:
                case OP_PUTROOTFH:
                case OP_SAVEFH:
                case OP_RESTOREFH:
                case OP_LOOKUP:
                case OP_LOOKUPP:
                case OP_GETFH:
                case OP_GETATTR:
                case OP_ACCESS:
                case OP_READLINK:
                        break;
                default:
                        return;
                }
        }
}

#define NFS4_DELAY_MAX_ATTEMPTS 8
#define NFS4_DELAY_BASE_MSECS   100u
#define NFS4_DELAY_MAX_MSECS    1000u

int
nfs4_pdu_retry_delay(struct rpc_context *rpc, struct rpc_pdu *pdu,
                     const COMPOUND4res *res)
{
        uint32_t count, delay, pos;

        /* Leave v4.0, GSS, zero-copy I/O and SEQUENCE errors unchanged. */
        if (!pdu->nfs4_delay_maxres || rpc->nfs4_minorversion == 0 ||
            rpc->is_udp || pdu->msg.body.cbody.cred.oa_flavor != AUTH_SYS || pdu->in.base ||
            pdu->do_not_retry || !pdu->nfs4_slot_held || !res ||
            res->status != NFS4ERR_DELAY ||
            pdu->nfs4_delay_attempts >= NFS4_DELAY_MAX_ATTEMPTS) {
                return 0;
        }
        count = res->resarray.resarray_len;
        if (count < 2 || count > pdu->nfs4_delay_maxres ||
            res->resarray.resarray_val[0].resop != OP_SEQUENCE ||
            res->resarray.resarray_val[0].nfs_resop4_u.opsequence.sr_status != NFS4_OK) {
                return 0;
        }

        /* A new logical request needs a new sequence, not a transport replay. */
        nfs4_session_put_slot(rpc, pdu->nfs4_slot, 0);
        pdu->nfs4_slot_held = 0;
        pdu->nfs4_slot_sent = 0;
        delay = pdu->nfs4_delay_attempts < 4 ?
                NFS4_DELAY_BASE_MSECS << pdu->nfs4_delay_attempts :
                NFS4_DELAY_MAX_MSECS;
        pdu->nfs4_delay_attempts++;
        pdu->nfs4_delay_until = rpc_current_time() + delay;

#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->rpc_mutex);
        }
#endif
        pdu->xid = rpc->xid++;
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->rpc_mutex);
        }
#endif
        /* Preserve the encoded arguments and the original caller's credentials. */
        pos = zdr_getpos(&pdu->zdr);
        zdr_setpos(&pdu->zdr, 0);
        (void)zdr_uint32_t(&pdu->zdr, &pdu->xid);
        zdr_setpos(&pdu->zdr, pos);
        pdu->pdu_stats.xid = pdu->xid;
        pdu->msg.xid = pdu->xid;
        RPC_LOG(rpc, 2, "NFS4ERR_DELAY: retry %u in %u ms",
                pdu->nfs4_delay_attempts, delay);
        return 1;
}

void
nfs4_defer_pdu(struct rpc_context *rpc, struct rpc_pdu *pdu)
{
        pdu->zdr_decode_buf = NULL;
        pdu->out.num_done = 0;
        rpc_reset_cursor(rpc, &pdu->in);
        pdu->timeout = 0;
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->rpc_mutex);
        }
#endif
        rpc_enqueue(&rpc->nfs4_delay_queue, pdu);
        rpc->nfs4_delay_queue_len++;
        rpc_wakeup_service_thread(rpc);
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->rpc_mutex);
        }
#endif
}

/* Milliseconds until the earliest pending DELAY retry, or -1 if none. */
int
nfs4_next_delay_msecs(struct rpc_context *rpc)
{
        struct rpc_pdu *pdu;
        uint64_t now, due = 0;
        int msecs;

#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->rpc_mutex);
        }
#endif
        for (pdu = rpc->nfs4_delay_queue.head; pdu; pdu = pdu->next) {
                if (due == 0 || pdu->nfs4_delay_until < due) {
                        due = pdu->nfs4_delay_until;
                }
        }
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->rpc_mutex);
        }
#endif
        if (due == 0) {
                return -1;
        }

        now = rpc_current_time();
        if (now >= due) {
                return 0;
        }
        msecs = (int)(due - now);

        return msecs;
}

void
nfs4_service_delayed(struct rpc_context *rpc)
{
        struct rpc_pdu *pdu, *next;
        uint64_t now = rpc_current_time();

#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_lock(&rpc->rpc_mutex);
        }
#endif
        for (pdu = rpc->nfs4_delay_queue.head; pdu; pdu = next) {
                next = pdu->next;
                if (now < pdu->nfs4_delay_until) {
                        continue;
                }
                rpc_remove_pdu_from_queue(&rpc->nfs4_delay_queue, pdu);
                rpc->nfs4_delay_queue_len--;
                pdu->nfs4_delay_until = 0;
                pdu_set_timeout(rpc, pdu, now);
                rpc_add_to_outqueue_lowp(rpc, pdu);
        }
#ifdef HAVE_MULTITHREADING
        if (rpc->multithreading_enabled) {
                nfs_mt_mutex_unlock(&rpc->rpc_mutex);
        }
#endif
}

/* Caller holds rpc_mutex. */
void
nfs4_requeue_delayed(struct rpc_context *rpc)
{
        struct rpc_pdu *pdu, *next;

        for (pdu = rpc->nfs4_delay_queue.head; pdu; pdu = next) {
                next = pdu->next;
                rpc_remove_pdu_from_queue(&rpc->nfs4_delay_queue, pdu);
                rpc->nfs4_delay_queue_len--;
                pdu->nfs4_delay_until = 0;
                rpc_return_to_outqueue(rpc, pdu);
        }
}

/*
 * Send a COMPOUND holding exactly one session management operation.
 *
 * BIND_CONN_TO_SESSION and DESTROY_SESSION are both operations that RFC 8881
 * requires to travel on their own, without a leading SEQUENCE, so they take
 * no slot and go out even when every slot is busy. prio lets the caller put
 * one at the head of the send queue, which is what rebinding a session to a
 * fresh connection needs: nothing else on that connection may be sent first.
 */
static struct rpc_pdu *
nfs4_session_op_task(struct rpc_context *rpc, rpc_cb cb, nfs_argop4 *op,
                     int prio, void *private_data, const char *what)
{
        struct rpc_pdu *pdu;
        COMPOUND4args args;

        pdu = rpc_allocate_pdu(rpc, NFS4_PROGRAM, NFS_V4, NFSPROC4_COMPOUND,
                               cb, private_data, (zdrproc_t)zdr_COMPOUND4res,
                               sizeof(COMPOUND4res));
        if (pdu == NULL) {
                rpc_set_error(rpc, "Out of memory. Failed to allocate pdu for "
                              "NFS4/%s", what);
                return NULL;
        }

        memset(&args, 0, sizeof(args));
        args.minorversion = rpc->nfs4_minorversion;
        args.argarray.argarray_len = 1;
        args.argarray.argarray_val = op;

        if (zdr_COMPOUND4args(&pdu->zdr, &args) == 0) {
                rpc_set_error(rpc, "ZDR error: Failed to encode COMPOUND4args "
                              "for %s", what);
                rpc_free_pdu(rpc, pdu);
                return NULL;
        }

        if (rpc_queue_pdu2(rpc, pdu, prio) != 0) {
                rpc_set_error(rpc, "Failed to queue pdu for NFS4/%s", what);
                return NULL;
        }

        return pdu;
}

/*
 * A session is bound to the connection it was created on. After an automatic
 * reconnect the session is still alive on the server, but the new connection
 * is not associated with it and every COMPOUND on it would be answered with
 * NFS4ERR_CONN_NOT_BOUND_TO_SESSION. This reassociates the two, and must be
 * the first thing sent on the new connection.
 */
struct rpc_pdu *
rpc_nfs4_bind_conn_to_session_task(struct rpc_context *rpc, rpc_cb cb,
                                   void *private_data)
{
        nfs_argop4 op;
        BIND_CONN_TO_SESSION4args *bargs;

        memset(&op, 0, sizeof(op));
        op.argop = OP_BIND_CONN_TO_SESSION;
        bargs = &op.nfs_argop4_u.opbindconntosession;

        memcpy(bargs->bctsa_sessid, rpc->nfs4_sessionid, sizeof(sessionid4));
        bargs->bctsa_dir = rpc->nfs4_cb_fn && !rpc_is_rdma(rpc) ?
                CDFC4_FORE_OR_BOTH : CDFC4_FORE;
        bargs->bctsa_use_conn_in_rdma_mode = 0;

        return nfs4_session_op_task(rpc, cb, &op, PDU_Q_PRIO_HI, private_data,
                                    "BIND_CONN_TO_SESSION");
}

/*
 * Release the session. Without this the server holds the session, and the
 * state under it, until the lease expires.
 */
struct rpc_pdu *
rpc_nfs4_destroy_session_task(struct rpc_context *rpc, rpc_cb cb,
                              void *private_data)
{
        nfs_argop4 op;

        memset(&op, 0, sizeof(op));
        op.argop = OP_DESTROY_SESSION;
        memcpy(op.nfs_argop4_u.opdestroysession.dsa_sessionid,
               rpc->nfs4_sessionid, sizeof(sessionid4));

        return nfs4_session_op_task(rpc, cb, &op, PDU_Q_PRIO_LOW, private_data,
                                    "DESTROY_SESSION");
}

/* Sent without SEQUENCE, once the client has no session left */
struct rpc_pdu *
rpc_nfs4_destroy_clientid_task(struct rpc_context *rpc, uint64_t clientid,
                               rpc_cb cb, void *private_data)
{
        nfs_argop4 op;

        memset(&op, 0, sizeof(op));
        op.argop = OP_DESTROY_CLIENTID;
        op.nfs_argop4_u.opdestroyclientid.dca_clientid = clientid;

        return nfs4_session_op_task(rpc, cb, &op, PDU_Q_PRIO_LOW, private_data,
                                    "DESTROY_CLIENTID");
}

/*
 * A COMPOUND that is nothing but its own SEQUENCE. It does no work; sending
 * one renews the session's lease, which is what keeps an otherwise idle
 * connection's session from being reaped by the server.
 *
 * It goes through the ordinary COMPOUND path so that it takes a slot and is
 * sequenced like anything else.
 */
struct rpc_pdu *
rpc_nfs4_renew_session_task(struct rpc_context *rpc, rpc_cb cb,
                            void *private_data)
{
        COMPOUND4args args;
        nfs_argop4 op;

        memset(&op, 0, sizeof(op));
        op.argop = OP_SEQUENCE;

        memset(&args, 0, sizeof(args));
        args.argarray.argarray_len = 1;
        args.argarray.argarray_val = &op;

        return rpc_nfs4_compound_task(rpc, cb, &args, private_data);
}

int
rpc_nfs4_session_is_valid(struct rpc_context *rpc)
{
        return rpc->nfs4_session_valid;
}

/*
 * Back channel. The server sends CB_NULL and CB_COMPOUND calls on our
 * connection. There is one back channel slot, so the server has at most one
 * CB_COMPOUND outstanding, and the last reply is kept to answer a replay.
 */
#define NFS4_CB_MAX_OPS   8
#define NFS4_CB_MAX_REPLY 16384

struct nfs4_cb_reply {
        nfsstat4 status;
        utf8str_cs tag;
        uint32_t nres;
        nfs_cb_resop4 res[NFS4_CB_MAX_OPS];
};

/* A reply that is already encoded, the cached one or a fresh one. */
struct nfs4_cb_raw {
        char *buf;
        uint32_t len;
};

void
nfs4_cb_reset(struct rpc_context *rpc)
{
        rpc->nfs4_cb_up = 0;
        rpc->nfs4_cb_seqid = 0;
        free(rpc->nfs4_cb_reply);
        rpc->nfs4_cb_reply = NULL;
        rpc->nfs4_cb_reply_len = 0;
}

static int
nfs4_cb_is_op(uint32_t op, uint32_t minorversion)
{
        /* CB_GETATTR .. CB_NOTIFY_DEVICEID, and CB_OFFLOAD in 4.2. */
        return op >= OP_CB_GETATTR && op <= (minorversion >= 2 ? 15 : 14);
}

/* The ops we decode and hand to the application. */
static int
nfs4_cb_app_op(uint32_t op)
{
        switch (op) {
        case OP_CB_GETATTR:
        case OP_CB_RECALL:
        case OP_CB_PUSH_DELEG:
        case OP_CB_RECALL_ANY:
        case OP_CB_RECALLABLE_OBJ_AVAIL:
        case OP_CB_OFFLOAD:
                return 1;
        }
        return 0;
}

static uint32_t
zdr_nfs4_cb_reply(ZDR *zdrs, struct nfs4_cb_reply *r)
{
        uint32_t i;

        if (!zdr_nfsstat4(zdrs, &r->status) ||
            !zdr_utf8str_cs(zdrs, &r->tag) ||
            !zdr_uint32_t(zdrs, &r->nres)) {
                return FALSE;
        }
        for (i = 0; i < r->nres; i++) {
                nfs_cb_resop4 *res = &r->res[i];

                if (nfs4_cb_app_op(res->resop) ||
                    res->resop == OP_CB_SEQUENCE ||
                    res->resop == OP_CB_ILLEGAL) {
                        if (!zdr_nfs_cb_resop4(zdrs, res)) {
                                return FALSE;
                        }
                } else if (!zdr_uint32_t(zdrs, &res->resop) ||
                           !zdr_nfsstat4(zdrs, &res->nfs_cb_resop4_u.opcbillegal.status)) {
                        /* Only failures for ops we do not decode. */
                        return FALSE;
                }
        }
        return TRUE;
}

static uint32_t
zdr_nfs4_cb_raw(ZDR *zdrs, struct nfs4_cb_raw *raw)
{
        return zdr_opaque(zdrs, raw->buf, raw->len);
}

static int
nfs4_cb_send_raw(struct rpc_context *rpc, uint32_t xid, char *buf,
                 uint32_t len)
{
        struct nfs4_cb_raw raw;

        raw.buf = buf;
        raw.len = len;
        return rpc_send_cb_reply(rpc, xid, SUCCESS, &raw,
                                 (zdrproc_t)zdr_nfs4_cb_raw, len);
}

/*
 * Check CB_SEQUENCE against the slot. Returns 1 for a new request, 0 for
 * a replay of the last one, and -1 with the error in res otherwise.
 */
static int
nfs4_cb_sequence(struct rpc_context *rpc, CB_SEQUENCE4args *args,
                 CB_SEQUENCE4res *res)
{
        CB_SEQUENCE4resok *ok = &res->CB_SEQUENCE4res_u.csr_resok4;

        if (!rpc->nfs4_session_valid ||
            memcmp(args->csa_sessionid, rpc->nfs4_sessionid,
                   sizeof(sessionid4))) {
                res->csr_status = NFS4ERR_BADSESSION;
                return -1;
        }
        if (args->csa_slotid != 0) {
                res->csr_status = NFS4ERR_BADSLOT;
                return -1;
        }
        /* Every new request's reply is cached, so this is a replay. */
        if (rpc->nfs4_cb_reply && args->csa_sequenceid == rpc->nfs4_cb_seqid) {
                return 0;
        }
        if (args->csa_sequenceid != rpc->nfs4_cb_seqid + 1) {
                res->csr_status = NFS4ERR_SEQ_MISORDERED;
                return -1;
        }

        res->csr_status = NFS4_OK;
        memcpy(ok->csr_sessionid, args->csa_sessionid, sizeof(sessionid4));
        ok->csr_sequenceid = args->csa_sequenceid;
        ok->csr_slotid = 0;
        ok->csr_highest_slotid = 0;
        ok->csr_target_highest_slotid = 0;
        return 1;
}

static int
nfs4_cb_compound(struct rpc_context *rpc, ZDR *zdr, uint32_t xid)
{
        struct nfs4_cb_reply r;
        nfs_cb_argop4 arg;
        uint32_t minorversion, ident, nops, i, pos;
        int new_request = 0, ret;
        char *buf;
        ZDR out;

        memset(&r, 0, sizeof(r));
        if (!zdr_utf8str_cs(zdr, &r.tag) ||
            !zdr_uint32_t(zdr, &minorversion) ||
            !zdr_uint32_t(zdr, &ident) ||
            !zdr_uint32_t(zdr, &nops)) {
                return rpc_send_cb_reply(rpc, xid, GARBAGE_ARGS, NULL, NULL, 0);
        }

        if (minorversion != rpc->nfs4_minorversion) {
                r.status = NFS4ERR_MINOR_VERS_MISMATCH;
                nops = 0;
        } else if (nops > NFS4_CB_MAX_OPS) {
                r.status = NFS4ERR_TOO_MANY_OPS;
                nops = 0;
        }

        for (i = 0; i < nops; i++) {
                nfs_cb_resop4 *res = &r.res[i];

                memset(&arg, 0, sizeof(arg));
                pos = zdr_getpos(zdr);
                if (!zdr_uint32_t(zdr, &arg.argop)) {
                        return rpc_send_cb_reply(rpc, xid, GARBAGE_ARGS,
                                                 NULL, NULL, 0);
                }
                r.nres++;
                res->resop = arg.argop;
                if (!nfs4_cb_is_op(arg.argop, minorversion)) {
                        res->resop = OP_CB_ILLEGAL;
                        r.status = NFS4ERR_OP_ILLEGAL;
                } else if (i == 0 && arg.argop != OP_CB_SEQUENCE) {
                        r.status = NFS4ERR_OP_NOT_IN_SESSION;
                } else if (i > 0 && arg.argop == OP_CB_SEQUENCE) {
                        r.status = NFS4ERR_SEQUENCE_POS;
                } else if (arg.argop == OP_CB_SEQUENCE) {
                        if (!zdr_CB_SEQUENCE4args(zdr, &arg.nfs_cb_argop4_u.opcbsequence)) {
                                return rpc_send_cb_reply(rpc, xid, GARBAGE_ARGS,
                                                         NULL, NULL, 0);
                        }
                        ret = nfs4_cb_sequence(rpc, &arg.nfs_cb_argop4_u.opcbsequence,
                                               &res->nfs_cb_resop4_u.opcbsequence);
                        if (ret == 0) {
                                return nfs4_cb_send_raw(rpc, xid,
                                                        rpc->nfs4_cb_reply,
                                                        rpc->nfs4_cb_reply_len);
                        }
                        new_request = ret == 1;
                        r.status = res->nfs_cb_resop4_u.opcbsequence.csr_status;
                } else if (nfs4_cb_app_op(arg.argop)) {
                        zdr_setpos(zdr, pos);
                        if (!zdr_nfs_cb_argop4(zdr, &arg)) {
                                return rpc_send_cb_reply(rpc, xid, GARBAGE_ARGS,
                                                         NULL, NULL, 0);
                        }
                        res->nfs_cb_resop4_u.opcbillegal.status = NFS4ERR_NOTSUPP;
                        if (rpc->nfs4_cb_fn) {
                                rpc->nfs4_cb_fn(rpc, &arg, res,
                                                rpc->nfs4_cb_private_data);
                        }
                        res->resop = arg.argop;
                        r.status = res->nfs_cb_resop4_u.opcbillegal.status;
                } else {
                        /* An op we cannot decode, so nothing after it either. */
                        r.status = NFS4ERR_NOTSUPP;
                }
                if (r.status != NFS4_OK) {
                        /* All CB results lead with their status. */
                        res->nfs_cb_resop4_u.opcbillegal.status = r.status;
                        break;
                }
        }

        buf = malloc(NFS4_CB_MAX_REPLY);
        if (buf == NULL) {
                return rpc_send_cb_reply(rpc, xid, SYSTEM_ERR, NULL, NULL, 0);
        }
        zdrmem_create(&out, buf, NFS4_CB_MAX_REPLY, ZDR_ENCODE);
        if (!zdr_nfs4_cb_reply(&out, &r)) {
                zdr_destroy(&out);
                free(buf);
                return rpc_send_cb_reply(rpc, xid, SYSTEM_ERR, NULL, NULL, 0);
        }
        ret = nfs4_cb_send_raw(rpc, xid, buf, zdr_getpos(&out));
        if (new_request) {
                free(rpc->nfs4_cb_reply);
                rpc->nfs4_cb_reply = buf;
                rpc->nfs4_cb_reply_len = zdr_getpos(&out);
                rpc->nfs4_cb_seqid++;
                buf = NULL;
        }
        zdr_destroy(&out);
        free(buf);
        return ret;
}

/*
 * A CALL from the server. Returns -1 only if the connection is unusable.
 */
int
nfs4_cb_process_call(struct rpc_context *rpc, char *buf, uint32_t size)
{
        struct rpc_msg call;
        ZDR zdr;
        int ret;

        memset(&call, 0, sizeof(call));
        zdrmem_create(&zdr, buf, size, ZDR_DECODE);
        if (!zdr_callmsg(rpc, &zdr, &call)) {
                RPC_LOG(rpc, 1, "ignoring a malformed back channel call");
                zdr_destroy(&zdr);
                return 0;
        }

        if (call.body.cbody.prog != NFS4_CALLBACK) {
                ret = rpc_send_cb_reply(rpc, call.xid, PROG_UNAVAIL, NULL,
                                        NULL, 0);
        } else if (call.body.cbody.vers != NFS_CB) {
                ret = rpc_send_cb_reply(rpc, call.xid, PROG_MISMATCH, NULL,
                                        NULL, 0);
        } else if (call.body.cbody.proc == CB_NULL) {
                ret = rpc_send_cb_reply(rpc, call.xid, SUCCESS, NULL,
                                        (zdrproc_t)zdr_void, 0);
        } else if (call.body.cbody.proc == CB_COMPOUND) {
                ret = nfs4_cb_compound(rpc, &zdr, call.xid);
        } else {
                ret = rpc_send_cb_reply(rpc, call.xid, PROC_UNAVAIL, NULL,
                                        NULL, 0);
        }
        zdr_destroy(&zdr);
        return ret;
}

#endif /* HAVE_NFS4_2 */

int
rpc_nfs4_enable_backchannel(struct rpc_context *rpc, rpc_nfs4_cb_fn fn,
                            void *private_data)
{
#ifdef HAVE_NFS4_2
        rpc->nfs4_cb_fn = fn;
        rpc->nfs4_cb_private_data = private_data;
        return 0;
#else
        (void)rpc; (void)fn; (void)private_data;
        return -1;
#endif
}

int
rpc_nfs4_backchannel_is_up(struct rpc_context *rpc)
{
#ifdef HAVE_NFS4_2
        return rpc->nfs4_cb_up;
#else
        (void)rpc;
        return 0;
#endif
}


struct rpc_pdu *rpc_nfs4_null_task(struct rpc_context *rpc, rpc_cb cb,
                                   void *private_data)
{
	struct rpc_pdu *pdu;

	pdu = rpc_allocate_pdu(rpc, NFS4_PROGRAM, NFS_V4, NFSPROC4_NULL, cb,
                               private_data, (zdrproc_t)zdr_void, 0);
	if (pdu == NULL) {
		rpc_set_error(rpc, "Out of memory. Failed to allocate pdu "
                              "for NFS4/NULL call");
		return NULL;
	}

	if (rpc_queue_pdu(rpc, pdu) != 0) {
		rpc_set_error(rpc, "Out of memory. Failed to queue pdu for "
                              "NFS4/NULL call");
		return NULL;
	}

	return pdu;
}

/* The most READ and READDIR data the reply to a COMPOUND can carry */
static size_t nfs4_max_reply_data(const struct COMPOUND4args *args)
{
	size_t max = 0;
	uint32_t i;

	for (i = 0; i < args->argarray.argarray_len; i++) {
		const nfs_argop4 *op = &args->argarray.argarray_val[i];

		if (op->argop == OP_READ) {
			max += op->nfs_argop4_u.opread.count;
		} else if (op->argop == OP_READDIR) {
			max += op->nfs_argop4_u.opreaddir.maxcount;
		}
	}
	return max;
}

static struct rpc_pdu *rpc_nfs4_compound_task_auth(struct rpc_context *rpc,
                                                   rpc_cb cb,
                                                   struct COMPOUND4args *args,
                                                   void *private_data,
                                                   size_t alloc_hint,
                                                   const struct AUTH *auth)
{
	struct rpc_pdu *pdu;

	pdu = rpc_allocate_pdu2_auth(rpc, NFS4_PROGRAM, NFS_V4, NFSPROC4_COMPOUND,
                               cb, private_data, (zdrproc_t)zdr_COMPOUND4res,
                               sizeof(COMPOUND4res),
                               alloc_hint, 0, auth);
	if (pdu == NULL) {
		return NULL;
	}

#ifdef HAVE_NFS4_2
	/*
	 * The minor version and the session both belong to the connection, not
	 * to each caller, so they are stamped here rather than at every one of
	 * the ~40 places that build a COMPOUND. The minor version stays 0
	 * unless the context selected NFSv4.2, and a COMPOUND that does not
	 * lead with SEQUENCE needs no slot. Without NFSv4.2 there is nothing
	 * but 0 to stamp, and callers already memset the args, so the whole
	 * thing compiles out.
	 */
	args->minorversion = rpc->nfs4_minorversion;
	/*
	 * Only a COMPOUND that leads with SEQUENCE, i.e. only NFSv4.2 once its
	 * session exists, is marked as needing a slot. NFSv4.0 builds no
	 * SEQUENCE and so is never gated on the slot table.
	 */
	if (nfs4_pdu_note_sequence(rpc, pdu, args,
				   zdr_getpos(&pdu->zdr)) < 0) {
		rpc_free_pdu(rpc, pdu);
		return NULL;
	}
#endif /* HAVE_NFS4_2 */

	if (zdr_COMPOUND4args(&pdu->zdr,  args) == 0) {
		rpc_set_error(rpc, "ZDR error: Failed to encode COMPOUND4args");
		rpc_free_pdu(rpc, pdu);
		return NULL;
	}

#ifdef HAVE_NFS4_2
        nfs4_pdu_note_delay(pdu, args);
#endif
	pdu->max_reply_data = nfs4_max_reply_data(args);

	if (rpc_queue_pdu(rpc, pdu) != 0) {
		rpc_set_error(rpc, "Out of memory. Failed to queue pdu for "
                              "NFS4/COMPOUND4 call");
		return NULL;
	}

	return pdu;
}

struct rpc_pdu *rpc_nfs4_compound_task2(struct rpc_context *rpc, rpc_cb cb,
                                        struct COMPOUND4args *args,
                                        void *private_data,
                                        size_t alloc_hint)
{
	return rpc_nfs4_compound_task_auth(rpc, cb, args, private_data,
	                                    alloc_hint, NULL);
}

struct rpc_pdu *rpc_nfs40_renew_task(struct rpc_context *rpc, rpc_cb cb,
                                    void *private_data)
{
	COMPOUND4args args;
	nfs_argop4 op;

	memset(&op, 0, sizeof(op));
	op.argop = OP_RENEW;
	op.nfs_argop4_u.oprenew.clientid = rpc->nfs40_clientid;
	memset(&args, 0, sizeof(args));
	args.argarray.argarray_len = 1;
	args.argarray.argarray_val = &op;
	return rpc_nfs4_compound_task_auth(rpc, cb, &args, private_data, 0,
	                                   rpc->nfs40_renew_auth);
}


struct rpc_pdu *rpc_nfs4_compound_task(struct rpc_context *rpc, rpc_cb cb,
                                       struct COMPOUND4args *args,
                                       void *private_data)
{
        return rpc_nfs4_compound_task2(rpc, cb, args, private_data, 0);
}

struct rpc_pdu *rpc_nfs4_readv_task(struct rpc_context *rpc, rpc_cb cb,
                                   const struct iovec *iov, int iovcnt,
                                   struct COMPOUND4args *args,
                                   void *private_data)
{
	struct rpc_pdu *pdu;
	int i;

        if (iovcnt == 0 || iov == NULL) {
		rpc_set_error(rpc, "Invalid arguments: iov and iovcnt must be specified");
		return NULL;
        }

        if (rpc->is_udp) {
		rpc_set_error(rpc, "Invalid arguments: READ not supported for UDP transport");
		return NULL;
        }

        /*
         * Don't accept more iovecs than what readv() can handle.
         */
        if (iovcnt > RPC_MAX_VECTORS) {
		rpc_set_error(rpc, "Invalid arguments: iovcnt must be <= %d", RPC_MAX_VECTORS);
		return NULL;
        }

	pdu = rpc_allocate_pdu2(rpc, NFS4_PROGRAM, NFS_V4, NFSPROC4_COMPOUND,
                               cb, private_data, (zdrproc_t)zdr_COMPOUND4res,
                                sizeof(COMPOUND4res), 0, 0);
	if (pdu == NULL) {
		rpc_set_error(rpc, "Out of memory. Failed to allocate pdu for "
                              "NFS4/COMPOUND call");
		return NULL;
	}

#ifdef HAVE_NFS4_2
	/*
	 * The minor version and the session both belong to the connection, not
	 * to each caller, so they are stamped here rather than at every one of
	 * the ~40 places that build a COMPOUND. The minor version stays 0
	 * unless the context selected NFSv4.2, and a COMPOUND that does not
	 * lead with SEQUENCE needs no slot. Without NFSv4.2 there is nothing
	 * but 0 to stamp, and callers already memset the args, so the whole
	 * thing compiles out.
	 */
	args->minorversion = rpc->nfs4_minorversion;
	/*
	 * Only a COMPOUND that leads with SEQUENCE, i.e. only NFSv4.2 once its
	 * session exists, is marked as needing a slot. NFSv4.0 builds no
	 * SEQUENCE and so is never gated on the slot table.
	 */
	if (nfs4_pdu_note_sequence(rpc, pdu, args,
				   zdr_getpos(&pdu->zdr)) < 0) {
		rpc_free_pdu(rpc, pdu);
		return NULL;
	}
#endif /* HAVE_NFS4_2 */

	if (zdr_COMPOUND4args(&pdu->zdr,  args) == 0) {
		rpc_set_error(rpc, "ZDR error: Failed to encode COMPOUND4args");
		rpc_free_pdu(rpc, pdu);
		return NULL;
	}

	pdu->in.base = (struct iovec *) malloc(sizeof(struct iovec) * iovcnt * 2);
	if (!pdu->in.base) {
		rpc_set_error(rpc, "error: Failed to allocate memory");
		rpc_free_pdu(rpc, pdu);
		return NULL;
	}

        pdu->in.iov = pdu->in.base;
        pdu->in.iov_ref = pdu->in.base + iovcnt;
	pdu->in.iovcnt = pdu->in.iovcnt_ref = iovcnt;

        for (i = 0; i < iovcnt; i++) {
                pdu->in.iov[i] = pdu->in.iov_ref[i] = iov[i];
                pdu->in.remaining_size += iov[i].iov_len;
        }

        pdu->requested_read_count = pdu->in.remaining_size;
        pdu->zero_copy_iov = 1;

	if (rpc_queue_pdu(rpc, pdu) != 0) {
		rpc_set_error(rpc, "Out of memory. Failed to queue pdu for "
                              "NFS4/COMPOUND4 call");
		return NULL;
	}

	return pdu;
}

struct rpc_pdu *rpc_nfs4_read_task(struct rpc_context *rpc, rpc_cb cb,
                                   void *buf, size_t count,
                                   struct COMPOUND4args *args,
                                   void *private_data)
{
	struct iovec iov;

	iov.iov_base = buf;
	iov.iov_len = count;

	return rpc_nfs4_readv_task(rpc, cb, &iov, 1, args, private_data);
}

struct rpc_pdu *rpc_nfs4_writev_task(struct rpc_context *rpc, rpc_cb cb,
                                     const struct iovec *iov, int iovcnt,
                                     struct COMPOUND4args *args,
                                     void *private_data)
{
	struct rpc_pdu *pdu;
        int start;
        uint32_t len;
        static uint32_t zero_padding;
        int i, copy_payload;

        if (iovcnt == 0 || iov == NULL) {
		rpc_set_error(rpc, "Invalid arguments: iov and iovcnt must be specified");
		return NULL;
        }

        if (iovcnt > 1 && rpc->is_udp) {
		rpc_set_error(rpc, "Invalid arguments: Vectored write not supported for UDP transport");
		return NULL;
        }

        len = 0;
        for (i = 0; i < iovcnt; i++) {
                len += iov[i].iov_len;
        }
        copy_payload = rpc_sec_covers_payload(rpc);

	pdu = rpc_allocate_pdu2(rpc, NFS4_PROGRAM, NFS_V4, NFSPROC4_COMPOUND,
                                cb, private_data, (zdrproc_t)zdr_COMPOUND4res,
                                sizeof(COMPOUND4res),
                                copy_payload ? len + 8 : 0, iovcnt);
	if (pdu == NULL) {
		rpc_set_error(rpc, "Out of memory. Failed to allocate pdu for "
                              "NFS4/COMPOUND call");
		return NULL;
	}

        start = zdr_getpos(&pdu->zdr);

#ifdef HAVE_NFS4_2
	/*
	 * The minor version and the session both belong to the connection, not
	 * to each caller, so they are stamped here rather than at every one of
	 * the ~40 places that build a COMPOUND. The minor version stays 0
	 * unless the context selected NFSv4.2, and a COMPOUND that does not
	 * lead with SEQUENCE needs no slot. Without NFSv4.2 there is nothing
	 * but 0 to stamp, and callers already memset the args, so the whole
	 * thing compiles out.
	 */
	args->minorversion = rpc->nfs4_minorversion;
	/*
	 * Only a COMPOUND that leads with SEQUENCE, i.e. only NFSv4.2 once its
	 * session exists, is marked as needing a slot. NFSv4.0 builds no
	 * SEQUENCE and so is never gated on the slot table.
	 */
	if (nfs4_pdu_note_sequence(rpc, pdu, args,
				   zdr_getpos(&pdu->zdr)) < 0) {
		rpc_free_pdu(rpc, pdu);
		return NULL;
	}
#endif /* HAVE_NFS4_2 */

	if (zdr_COMPOUND4args(&pdu->zdr,  args) == 0) {
		rpc_set_error(rpc, "ZDR error: Failed to encode COMPOUND4args");
		rpc_free_pdu(rpc, pdu);
		return NULL;
	}

        if (copy_payload) {
                if (rpc_zdr_put_payload(&pdu->zdr, iov, iovcnt, len) < 0) {
                        rpc_set_error(rpc, "ZDR error: Failed to encode WRITE4 data");
                        rpc_free_pdu(rpc, pdu);
                        return NULL;
                }
                goto queue;
        }

        /* Add an iovector for the COMPOUND4/.../WRITE4 header */
        if (rpc_add_iovector(rpc, &pdu->out, &pdu->outdata.data[start + 4],
                             zdr_getpos(&pdu->zdr) - start, NULL) < 0) {
		rpc_free_pdu(rpc, pdu);
		return NULL;
        }

        /* Add an iovector for the length of the byte/array blob */
        start = zdr_getpos(&pdu->zdr);
        zdr_u_int(&pdu->zdr, &len);
        if (rpc_add_iovector(rpc, &pdu->out, &pdu->outdata.data[start + 4],
                             4, NULL) < 0) {
		rpc_free_pdu(rpc, pdu);
		return NULL;
        }

        /* Add iovector(s) for the data itself */
        for (i = 0; i < iovcnt; i++) {
                if (rpc_add_iovector(rpc, &pdu->out,
                                     iov[i].iov_base,
                                     iov[i].iov_len, NULL) < 0) {
                        rpc_free_pdu(rpc, pdu);
                        return NULL;
                }
        }

        /* We may need to pad this to 4 byte boundary */
        if (len & 0x03) {
                if (rpc_add_iovector(rpc, &pdu->out, (char *)&zero_padding,
                                     4 - (len & 0x03),
                                     NULL) < 0) {
                        rpc_free_pdu(rpc, pdu);
                        return NULL;
                }
        }

 queue:
	if (rpc_queue_pdu(rpc, pdu) != 0) {
		rpc_set_error(rpc, "Out of memory. Failed to queue pdu for "
                              "NFS4/COMPOUND4 call");
		return NULL;
	}

	return pdu;
}

struct rpc_pdu *rpc_nfs4_write_task(struct rpc_context *rpc, rpc_cb cb,
                                    const void *buf, size_t count,
                                    struct COMPOUND4args *args,
                                    void *private_data)
{
        /*
         * We don't have an iovec definition with const iov_base pointer, but
         * rpc_nfs4_writev_task() won't modify the contents of *buf, so the
         * following cast is safe.
         */
        struct iovec iov;

        iov.iov_base = (void *) buf;
        iov.iov_len = count;

        return rpc_nfs4_writev_task(rpc, cb, &iov, 1, args, private_data);
}
