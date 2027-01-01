AM_CPPFLAGS = -I${srcdir}/../include -I${srcdir}/../include/nfsc \
	"-D_U_=__attribute__((unused))" \
	"-D_R_(A,B)=__attribute__((format(printf,A,B)))"
AM_CFLAGS = $(WARN_CFLAGS)
LDADD = ../lib/libnfs.la

check_PROGRAMS = prog_zdr_alignment
TESTS = prog_zdr_alignment

noinst_PROGRAMS = prog_access prog_access2 prog_chmod prog_chown \
	prog_concurrent prog_create \
	prog_fallocate prog_fchmod prog_fchown prog_fstat prog_ftruncate prog_lchmod \
	prog_lchown prog_link prog_lseek prog_lstat prog_mkdir \
	prog_mknod prog_mount prog_opendir prog_open_read prog_open_write \
	prog_rename prog_rmdir prog_stat prog_statvfs prog_symlink \
	prog_timeout prog_truncate prog_unlink prog_utimes \
	prog_read_update_pos prog_readonly prog_parse_url_full \
	prog_nfs4_getattr prog_nfs4_open_lock prog_nfs4_stat prog_nfs41_notsup

EXTRA_PROGRAMS = ld_timeout
CLEANFILES = ld_timeout.o ld_timeout.so

check_PROGRAMS += prog_reconnect prog_nfs4_delay prog_nfs4_errno prog_nfs40_renew prog_nfs4_backchannel prog_nfs4_deep_path prog_nfs4_link_notdir prog_nfs4_setattr_stateid prog_nfs41_reclaim_complete
TESTS += prog_reconnect prog_nfs4_delay prog_nfs4_errno prog_nfs40_renew prog_nfs4_backchannel prog_nfs4_deep_path prog_nfs4_link_notdir prog_nfs4_setattr_stateid prog_nfs41_reclaim_complete

ld_timeout_SOURCES = ld_timeout.c
ld_timeout_CFLAGS = $(AM_CFLAGS) -fPIC

bin_SCRIPTS = ld_timeout.so

ld_timeout.o: ld_timeout-ld_timeout.o
	$(LIBTOOL) --mode=link $(CC) -o $@ $^

ld_timeout.so: ld_timeout.o
	$(CC) -shared -o ld_timeout.so ld_timeout.o -ldl



T = `ls test_*.sh`

test: $(noinst_PROGRAMS)
	for TEST in $(T); do \
		echo "Running $$TEST"; \
		echo "--------------"; \
		sh $$TEST || exit 1;   \
		echo "--------------"; \
		echo; \
	done

noinst_PROGRAMS += prog_zdr_bytes_zero prog_zdr_maxsize prog_zdr_unaligned \
	prog_zdr_mount_list
prog_zdr_mount_list_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/../mount

check-local: prog_zdr_bytes_zero$(EXEEXT) prog_zdr_maxsize$(EXEEXT) \
	prog_zdr_unaligned$(EXEEXT) prog_zdr_mount_list$(EXEEXT)
	./prog_zdr_bytes_zero$(EXEEXT)
	./prog_zdr_maxsize$(EXEEXT)
	./prog_zdr_unaligned$(EXEEXT)
	./prog_zdr_mount_list$(EXEEXT)

check_PROGRAMS += prog_service_error
TESTS += prog_service_error
check_PROGRAMS += prog_sem_eintr
TESTS += prog_sem_eintr
check_PROGRAMS += prog_mt_thread_ctx_race
TESTS += prog_mt_thread_ctx_race

check_PROGRAMS += prog_server_reply
TESTS += prog_server_reply

check_PROGRAMS += prog_fragments
TESTS += prog_fragments
prog_fragments_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/../mount

check_PROGRAMS += prog_nfs3_read_reply
TESTS += prog_nfs3_read_reply

check_PROGRAMS += prog_reading_pdu
TESTS += prog_reading_pdu

check_PROGRAMS += prog_read_reconnect
TESTS += prog_read_reconnect

check_PROGRAMS += prog_close_handle
TESTS += prog_close_handle
prog_close_handle_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/../mount -I$(srcdir)/../portmap

check_PROGRAMS += prog_nfs4_state_loss
TESTS += prog_nfs4_state_loss

check_PROGRAMS += prog_nfs4_fcntl_fail
TESTS += prog_nfs4_fcntl_fail

check_PROGRAMS += prog_nfs4_lock_state
TESTS += prog_nfs4_lock_state

check_PROGRAMS += prog_tls_reconnect
TESTS += prog_tls_reconnect

check_PROGRAMS += prog_tls_handshake
TESTS += prog_tls_handshake
prog_tls_handshake_LDADD = $(LDADD) $(TLS_LIBS) -lpthread

check_PROGRAMS += prog_nfs4_seq_refused
TESTS += prog_nfs4_seq_refused

check_PROGRAMS += prog_nfs4_cached_reply
TESTS += prog_nfs4_cached_reply

check_PROGRAMS += prog_udp_reply
TESTS += prog_udp_reply

check_PROGRAMS += prog_nfs3_readdir_lookup
TESTS += prog_nfs3_readdir_lookup
prog_nfs3_readdir_lookup_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/../mount -I$(srcdir)/../portmap

check_PROGRAMS += prog_readdir_names
TESTS += prog_readdir_names

check_PROGRAMS += prog_nfs4_op_status
TESTS += prog_nfs4_op_status
check_PROGRAMS += prog_normalize_path
TESTS += prog_normalize_path
check_PROGRAMS += prog_parse_url_args
TESTS += prog_parse_url_args

check_PROGRAMS += prog_nfs4_mount_rejected
TESTS += prog_nfs4_mount_rejected

check_PROGRAMS += prog_nfs3_nested_mount
TESTS += prog_nfs3_nested_mount
prog_nfs3_nested_mount_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/../mount

check_PROGRAMS += prog_remount
TESTS += prog_remount
prog_remount_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/../mount -I$(srcdir)/../nfs4 -I$(srcdir)/../portmap

check_PROGRAMS += prog_nfsstat
TESTS += prog_nfsstat
prog_nfsstat_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/../mount
