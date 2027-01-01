/* SPDX-License-Identifier: GPL-3.0-or-later */
/* What the xprtsec=tls handshake offers to, and requires from, the server.
 * Local TLS peer; neither an NFS server nor kTLS is needed. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#if !defined(WIN32) && defined(HAVE_TLS)
#include <gnutls/gnutls.h>
#include <linux/tls.h>
#endif
/* Without TLS 1.3 in gnutls and the kernel headers there is less to check */
#if defined(WIN32) || !defined(HAVE_TLS) || !defined(TLS_1_3_VERSION) || \
	GNUTLS_VERSION_NUMBER < 0x030605
int main(void) { return 77; }
#else
#include <stdint.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
/* The handshake is the code under test. Its last step, which hands the keys to
 * the kernel, is replaced below. */
#include "../tls/handshake.c"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define SERVER_NAME "nfs.example.com"
#define PRIORITY "LIBNFS_TLS_GNUTLS_PRIORITY_STRING"
#define TLS12 "NORMAL:-VERS-ALL:+VERS-TLS1.2"

static int ktls_calls;
int setup_ktls(gnutls_session_t session)
{
	(void)session;
	ktls_calls++;
	return 0;
}

static gnutls_x509_crt_t ca;
static gnutls_x509_privkey_t ca_key;

/* Certificate for @name, limited to @purpose if that is set. A CA if @name is
 * NULL. */
static gnutls_x509_crt_t issue(const char *name, const char *purpose,
			       gnutls_x509_privkey_t *key)
{
	static unsigned char serial;
	gnutls_x509_crt_t crt;
	const time_t now = time(NULL);

	CHECK(gnutls_x509_privkey_init(key) == 0);
	CHECK(gnutls_x509_privkey_generate(*key, GNUTLS_PK_ECDSA,
			GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1), 0) == 0);
	CHECK(gnutls_x509_crt_init(&crt) == 0);
	CHECK(gnutls_x509_crt_set_version(crt, 3) == 0);
	serial++;
	CHECK(gnutls_x509_crt_set_serial(crt, &serial, 1) == 0);
	CHECK(gnutls_x509_crt_set_activation_time(crt, now - 3600) == 0);
	CHECK(gnutls_x509_crt_set_expiration_time(crt, now + 3600) == 0);
	CHECK(gnutls_x509_crt_set_dn(crt, name ? "CN=peer" : "CN=test CA", NULL) == 0);
	CHECK(gnutls_x509_crt_set_key(crt, *key) == 0);
	CHECK(gnutls_x509_crt_set_basic_constraints(crt, name == NULL, -1) == 0);
	if (name == NULL) {
		CHECK(gnutls_x509_crt_set_key_usage(crt, GNUTLS_KEY_KEY_CERT_SIGN) == 0);
		CHECK(gnutls_x509_crt_sign2(crt, crt, *key, GNUTLS_DIG_SHA256, 0) == 0);
		return crt;
	}
	CHECK(gnutls_x509_crt_set_subject_alt_name(crt, GNUTLS_SAN_DNSNAME, name,
						   strlen(name), GNUTLS_FSAN_SET) == 0);
	if (purpose)
		CHECK(gnutls_x509_crt_set_key_purpose_oid(crt, purpose, 0) == 0);
	CHECK(gnutls_x509_crt_sign2(crt, ca, ca_key, GNUTLS_DIG_SHA256, 0) == 0);
	return crt;
}

struct peer {
	/* What the server is like */
	const char *name, *purpose, *priority, *alpn;
	/* What it saw */
	int fd, ret, version, got_sunrpc;
};

static void *serve(void *arg)
{
	struct peer *p = arg;
	gnutls_certificate_credentials_t cred;
	gnutls_x509_privkey_t key;
	gnutls_x509_crt_t crt = issue(p->name, p->purpose, &key);
	gnutls_session_t session;
	gnutls_datum_t alpn;

	CHECK(gnutls_certificate_allocate_credentials(&cred) == 0);
	CHECK(gnutls_certificate_set_x509_key(cred, &crt, 1, key) == 0);
	CHECK(gnutls_init(&session, GNUTLS_SERVER) == 0);
	CHECK(gnutls_priority_set_direct(session, p->priority, NULL) == 0);
	CHECK(gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, cred) == 0);
	if (p->alpn) {
		alpn.data = (unsigned char *)(uintptr_t)p->alpn;
		alpn.size = strlen(p->alpn);
		CHECK(gnutls_alpn_set_protocols(session, &alpn, 1,
						GNUTLS_ALPN_MANDATORY) == 0);
	}
	gnutls_transport_set_int(session, p->fd);
	do {
		p->ret = gnutls_handshake(session);
	} while (p->ret < 0 && !gnutls_error_is_fatal(p->ret));
	p->version = gnutls_protocol_get_version(session);
	p->got_sunrpc = gnutls_alpn_get_selected_protocol(session, &alpn) == 0 &&
			alpn.size == 6 && !memcmp(alpn.data, "sunrpc", 6);
	/* Do not leave the client waiting if the server gave up */
	shutdown(p->fd, SHUT_WR);
	gnutls_deinit(session);
	gnutls_certificate_free_credentials(cred);
	gnutls_x509_crt_deinit(crt);
	gnutls_x509_privkey_deinit(key);
	return NULL;
}

static enum tls_handshake_state handshake(struct peer *p)
{
	struct sockaddr_in address = {0};
	socklen_t length = sizeof(address);
	enum tls_handshake_state state;
	struct rpc_context *rpc = rpc_init_context();
	const int listener = socket(AF_INET, SOCK_STREAM, 0);
	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	pthread_t thread;

	CHECK(rpc != NULL && listener >= 0 && fd >= 0);
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	CHECK(bind(listener, (struct sockaddr *)&address, sizeof(address)) == 0);
	CHECK(listen(listener, 1) == 0);
	CHECK(getsockname(listener, (struct sockaddr *)&address, &length) == 0);
	CHECK(connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0);
	p->fd = accept(listener, NULL, NULL);
	CHECK(p->fd >= 0);

	rpc_set_fd(rpc, fd);
	rpc->is_connected = 1;
	rpc->server = strdup(SERVER_NAME);
	rpc->wanted_xprtsec = RPC_XPRTSEC_TLS;
	CHECK(tls_global_init(rpc) == 0);

	ktls_calls = 0;
	CHECK(pthread_create(&thread, NULL, serve, p) == 0);
	do {
		state = do_tls_handshake(rpc);
		rpc->tls_context.state = state;
	} while (state == TLS_HANDSHAKE_IN_PROGRESS);
	CHECK(rpc->tls_context.session == NULL);
	CHECK(ktls_calls == (state == TLS_HANDSHAKE_COMPLETED));

	/* Do not leave the server waiting if the client gave up */
	shutdown(fd, SHUT_RDWR);
	CHECK(pthread_join(thread, NULL) == 0);
	close(p->fd);
	close(listener);
	rpc_destroy_context(rpc);
	return state;
}

static void accepts(const char *what, struct peer p)
{
	CHECK(handshake(&p) == TLS_HANDSHAKE_COMPLETED && p.ret == 0);
	CHECK(p.version == GNUTLS_TLS1_3);
	CHECK(p.got_sunrpc == (p.alpn != NULL));
	printf("PASS: accepts %s\n", what);
}

static void refuses(const char *what, struct peer p)
{
	CHECK(handshake(&p) == TLS_HANDSHAKE_FAILED);
	printf("PASS: refuses %s\n", what);
}

int main(void)
{
	char path[] = "/tmp/libnfs-tls-ca-XXXXXX";
	const struct peer good = { .name = SERVER_NAME, .priority = "NORMAL",
				   .purpose = GNUTLS_KP_TLS_WWW_SERVER,
				   .alpn = "sunrpc" };
	struct peer p;
	gnutls_datum_t pem;
	int fd;

	alarm(20);
	unsetenv(PRIORITY);
	unsetenv("LIBNFS_TLS_TRUSTED_CA_DIR");
	unsetenv("LIBNFS_TLS_CLIENT_CERT_PEM");
	unsetenv("LIBNFS_TLS_CLIENT_KEY_PEM");
	setenv("KTLS_SKIP_KERNEL_VERSION_CHECK", "1", 1);

	ca = issue(NULL, NULL, &ca_key);
	CHECK(gnutls_x509_crt_export2(ca, GNUTLS_X509_FMT_PEM, &pem) == 0);
	fd = mkstemp(path);
	CHECK(fd >= 0 && write(fd, pem.data, pem.size) == (ssize_t)pem.size);
	close(fd);
	gnutls_free(pem.data);
	setenv("LIBNFS_TLS_TRUSTED_CA_PEM", path, 1);

	accepts("a TLS 1.3 server that answers with ALPN \"sunrpc\"", good);
	unlink(path);
	p = good; p.alpn = NULL;
	accepts("a server that does not know ALPN", p);
	p = good; p.alpn = "http/1.1";
	refuses("a server that only talks another protocol", p);

	p = good; p.purpose = TLS_KP_RPC_SERVER;
	accepts("a certificate for an RPC-with-TLS server", p);
	p = good; p.purpose = NULL;
	accepts("a certificate without an extended key usage", p);
	p = good; p.purpose = GNUTLS_KP_TLS_WWW_CLIENT;
	refuses("a certificate that is only good for a client", p);
	p = good; p.name = "other.example.com";
	refuses("a certificate for another host", p);

	p = good; p.priority = TLS12;
	refuses("TLS 1.2", p);
	setenv(PRIORITY, "default", 1);
	refuses("TLS 1.2 with the default priority of gnutls", p);
	accepts("TLS 1.3 with the default priority of gnutls", good);
	setenv(PRIORITY, TLS12, 1);
	CHECK(handshake(&p) == TLS_HANDSHAKE_COMPLETED && p.version == GNUTLS_TLS1_2);
	puts("PASS: uses TLS 1.2 if the user asks for it");

	gnutls_x509_crt_deinit(ca);
	gnutls_x509_privkey_deinit(ca_key);
	return 0;
}
#endif
