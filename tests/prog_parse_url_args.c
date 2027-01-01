/* Numbers in a URL, which can come from a user, a playlist or a config file. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#ifdef WIN32
int main(void) { return 77; }
#else
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "libnfs.h"
#include "libnfs-raw.h"
#include "libnfs-private.h"

#define ARGS(args) "nfs://127.0.0.1/dir/file?" args
#define PORT(port) "nfs://127.0.0.1:" port "/dir/file"

enum { REJECTED, ACCEPTED, UID, GID, URL_PORT, RSIZE, WSIZE, DIRCOUNT,
       MAXCOUNT, TIMEOUT, VERS };

/* What a URL must set, and to which value. */
static const struct {
        const char *url;
        int what;
        int64_t value;
} urls[] = {
        { ARGS("uid=0"), UID, 0 },
        { ARGS("uid=1000&gid=100"), UID, 1000 },
        { ARGS("uid=1000&gid=100"), GID, 100 },
        { ARGS("uid=4294967294"), UID, 4294967294LL },
        { ARGS("gid=-2"), GID, 4294967294LL },
        { ARGS("uid="), REJECTED, 0 },
        { ARGS("uid=abc"), REJECTED, 0 },
        { ARGS("uid=1000x"), REJECTED, 0 },
        { ARGS("uid=4294967296"), REJECTED, 0 },
        { ARGS("uid=99999999999999999999"), REJECTED, 0 },
        { ARGS("gid=root"), REJECTED, 0 },
        { ARGS("gid=-2147483649"), REJECTED, 0 },

        { PORT("2049"), URL_PORT, 2049 },
        { PORT("65536"), REJECTED, 0 },
        { PORT("80abc"), REJECTED, 0 },
        { PORT("4294967297"), REJECTED, 0 },
        { ARGS("nfsport=65535"), URL_PORT, 65535 },
        { ARGS("mountport=635"), URL_PORT, 635 },
        { ARGS("nfsport=65616"), REJECTED, 0 },
        { ARGS("nfsport=-1"), REJECTED, 0 },
        { ARGS("nfsport=80x"), REJECTED, 0 },
        { ARGS("mountport=4294967297"), REJECTED, 0 },

        { ARGS("rsize=65536"), RSIZE, 65536 },
        { ARGS("rsize=1"), RSIZE, NFS_MIN_XFER_SIZE },
        { ARGS("wsize=70000"), WSIZE, 69632 },
        { ARGS("wsize=4294967295"), WSIZE, NFS_MAX_XFER_SIZE },
        { ARGS("rsize=-1"), REJECTED, 0 },
        { ARGS("rsize=1M"), REJECTED, 0 },
        { ARGS("wsize=64k"), REJECTED, 0 },
        { ARGS("wsize=4294967296"), REJECTED, 0 },
        { ARGS("readdir-buffer=16384"), DIRCOUNT, 16384 },
        { ARGS("readdir-buffer=16384"), MAXCOUNT, 16384 },
        { ARGS("readdir-buffer=8192,32768"), DIRCOUNT, 8192 },
        { ARGS("readdir-buffer=8192,32768"), MAXCOUNT, 32768 },
        { ARGS("readdir-buffer=8192,"), REJECTED, 0 },
        { ARGS("readdir-buffer=,8192"), REJECTED, 0 },
        { ARGS("readdir-buffer=8192,8192,8192"), REJECTED, 0 },
        { ARGS("readdir-buffer=8192x,8192"), REJECTED, 0 },

        { ARGS("timeo=100"), TIMEOUT, 10000 },
        { ARGS("timeo=99"), REJECTED, 0 },
        { ARGS("timeo=600s"), REJECTED, 0 },
        { ARGS("retrans=0"), ACCEPTED, 0 },
        { ARGS("retrans=-1"), REJECTED, 0 },
        { ARGS("retrans=2x"), REJECTED, 0 },
        { ARGS("autoreconnect=-1"), ACCEPTED, 0 },
        { ARGS("autoreconnect=-2"), REJECTED, 0 },
        { ARGS("autoreconnect=forever"), REJECTED, 0 },
        { ARGS("tcp-syncnt=3&debug=2"), ACCEPTED, 0 },
        { ARGS("tcp-syncnt=-1"), REJECTED, 0 },
        { ARGS("debug=verbose"), REJECTED, 0 },
        { ARGS("dircache=0&auto-traverse-mounts=1"), ACCEPTED, 0 },
        { ARGS("dircache=true"), REJECTED, 0 },
        { ARGS("dircache=2"), REJECTED, 0 },
        { ARGS("auto-traverse-mounts=yes"), REJECTED, 0 },
        { ARGS("rawmountpath=on"), REJECTED, 0 },

        { ARGS("version=3"), VERS, NFS_V3 },
        { ARGS("version=4"), VERS, NFS_V4 },
        { ARGS("version="), REJECTED, 0 },
        { ARGS("version=3abc"), REJECTED, 0 },
        { ARGS("version=4.x"), REJECTED, 0 },
};

static int64_t get(struct nfs_context *nfs, struct nfs_url *url, int what)
{
        switch (what) {
        case UID:
                return (uint32_t)nfs->rpc->uid;
        case GID:
                return (uint32_t)nfs->rpc->gid;
        case URL_PORT:
                return url->port;
        case RSIZE:
                return nfs_get_readmax(nfs);
        case WSIZE:
                return nfs_get_writemax(nfs);
        case DIRCOUNT:
                return nfs->nfsi->readdir_dircount;
        case MAXCOUNT:
                return nfs_get_readdir_maxcount(nfs);
        case TIMEOUT:
                return nfs_get_timeout(nfs);
        case VERS:
                return nfs_get_version(nfs);
        }
        return 0;
}

int main(void)
{
        size_t i;
        int failed = 0;

        for (i = 0; i < sizeof(urls) / sizeof(urls[0]); i++) {
                struct nfs_context *nfs = nfs_init_context();
                struct nfs_url *url;

                if (nfs == NULL) {
                        return 1;
                }
                url = nfs_parse_url_full(nfs, urls[i].url);
                if (urls[i].what == REJECTED) {
                        if (url != NULL || nfs_get_error(nfs)[0] == '\0') {
                                fprintf(stderr, "FAIL \"%s\" was accepted\n",
                                        urls[i].url);
                                failed = 1;
                        }
                } else if (url == NULL) {
                        fprintf(stderr, "FAIL \"%s\": %s\n", urls[i].url,
                                nfs_get_error(nfs));
                        failed = 1;
                } else if (get(nfs, url, urls[i].what) != urls[i].value) {
                        fprintf(stderr, "FAIL \"%s\": %lld, expected %lld\n",
                                urls[i].url,
                                (long long)get(nfs, url, urls[i].what),
                                (long long)urls[i].value);
                        failed = 1;
                }
                if (url != NULL) {
                        nfs_destroy_url(url);
                }
                nfs_destroy_context(nfs);
        }
        return failed;
}
#endif
