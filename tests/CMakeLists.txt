find_library(DL_LIBRARY dl)

set(TEST_PROGS prog_access
               prog_access2
               prog_chmod
               prog_chown
               prog_concurrent
               prog_create
               prog_fchmod
               prog_fchown
               prog_fstat
               prog_fallocate
               prog_ftruncate
               prog_lchmod
               prog_lchown
               prog_link
               prog_lseek
               prog_lstat
               prog_mkdir
               prog_mknod
               prog_mount
               prog_nfs4_getattr
               prog_nfs4_open_lock
               prog_nfs4_stat
               prog_nfs41_notsup
               prog_open_read
               prog_open_write
               prog_opendir
               prog_parse_url_full
               prog_read_update_pos
               prog_rename
               prog_rmdir
               prog_stat
               prog_statvfs
               prog_symlink
               prog_timeout
               prog_truncate
               prog_unlink
               prog_utimes
               prog_zdr_alignment)

foreach(TARGET ${TEST_PROGS})
  add_executable(${TARGET} ${TARGET}.c)
  target_link_libraries(${TARGET} nfs)
endforeach()

add_test(NAME zdr_alignment COMMAND prog_zdr_alignment)

add_library(ld_timeout SHARED ld_timeout.c)
set_target_properties(ld_timeout PROPERTIES PREFIX "")
target_link_libraries(ld_timeout nfs ${DL_LIBRARY})

set(UNIT_TEST_PROGS prog_reconnect prog_nfs4_delay prog_nfs4_errno prog_nfs40_renew prog_nfs4_backchannel prog_nfs4_deep_path prog_nfs4_link_notdir prog_nfs4_setattr_stateid prog_nfs41_reclaim_complete prog_normalize_path prog_parse_url_args)

foreach(TARGET ${UNIT_TEST_PROGS})
  add_executable(${TARGET} ${TARGET}.c)
  target_link_libraries(${TARGET} nfs)
  add_test(NAME ${TARGET} COMMAND ${TARGET})
  set_tests_properties(${TARGET} PROPERTIES SKIP_RETURN_CODE 77)
endforeach()

file(GLOB TESTS test_*.sh)

file(COPY functions.sh DESTINATION ${CMAKE_CURRENT_BINARY_DIR})

foreach(TEST ${TESTS})
  file(COPY ${TEST} DESTINATION ${CMAKE_CURRENT_BINARY_DIR})
  add_test(NAME ${TEST}
           COMMAND ${TEST}
           WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
endforeach()

add_executable(prog_zdr_bytes_zero prog_zdr_bytes_zero.c)
target_link_libraries(prog_zdr_bytes_zero nfs)
add_test(NAME zdr_bytes_zero COMMAND prog_zdr_bytes_zero)

add_executable(prog_zdr_maxsize prog_zdr_maxsize.c)
target_link_libraries(prog_zdr_maxsize nfs)
add_test(NAME zdr_maxsize COMMAND prog_zdr_maxsize)

add_executable(prog_zdr_unaligned prog_zdr_unaligned.c)
target_link_libraries(prog_zdr_unaligned nfs)
add_test(NAME zdr_unaligned COMMAND prog_zdr_unaligned)

add_executable(prog_zdr_mount_list prog_zdr_mount_list.c)
target_include_directories(prog_zdr_mount_list PRIVATE ../mount)
target_link_libraries(prog_zdr_mount_list nfs)
add_test(NAME zdr_mount_list COMMAND prog_zdr_mount_list)

add_executable(prog_service_error prog_service_error.c)
target_link_libraries(prog_service_error nfs)
add_test(NAME prog_service_error COMMAND prog_service_error)

add_executable(prog_sem_eintr prog_sem_eintr.c)
target_link_libraries(prog_sem_eintr nfs)
add_test(NAME prog_sem_eintr COMMAND prog_sem_eintr)
set_tests_properties(prog_sem_eintr PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_mt_thread_ctx_race prog_mt_thread_ctx_race.c)
target_link_libraries(prog_mt_thread_ctx_race nfs)
add_test(NAME prog_mt_thread_ctx_race COMMAND prog_mt_thread_ctx_race)
set_tests_properties(prog_mt_thread_ctx_race PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_server_reply prog_server_reply.c)
target_link_libraries(prog_server_reply nfs)
add_test(NAME prog_server_reply COMMAND prog_server_reply)

add_executable(prog_fragments prog_fragments.c)
target_include_directories(prog_fragments PRIVATE ../mount)
target_link_libraries(prog_fragments nfs)
add_test(NAME prog_fragments COMMAND prog_fragments)

add_executable(prog_nfs3_read_reply prog_nfs3_read_reply.c)
target_link_libraries(prog_nfs3_read_reply nfs)
add_test(NAME prog_nfs3_read_reply COMMAND prog_nfs3_read_reply)

add_executable(prog_reading_pdu prog_reading_pdu.c)
target_link_libraries(prog_reading_pdu nfs)
add_test(NAME prog_reading_pdu COMMAND prog_reading_pdu)

add_executable(prog_read_reconnect prog_read_reconnect.c)
target_link_libraries(prog_read_reconnect nfs)
add_test(NAME prog_read_reconnect COMMAND prog_read_reconnect)

add_executable(prog_close_handle prog_close_handle.c)
target_include_directories(prog_close_handle PRIVATE ../mount ../portmap)
target_link_libraries(prog_close_handle nfs)
add_test(NAME prog_close_handle COMMAND prog_close_handle)
set_tests_properties(prog_close_handle PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_nfs4_state_loss prog_nfs4_state_loss.c)
target_link_libraries(prog_nfs4_state_loss nfs)
add_test(NAME prog_nfs4_state_loss COMMAND prog_nfs4_state_loss)

add_executable(prog_nfs4_fcntl_fail prog_nfs4_fcntl_fail.c)
target_link_libraries(prog_nfs4_fcntl_fail nfs)
add_test(NAME prog_nfs4_fcntl_fail COMMAND prog_nfs4_fcntl_fail)
set_tests_properties(prog_nfs4_fcntl_fail PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_nfs4_lock_state prog_nfs4_lock_state.c)
target_link_libraries(prog_nfs4_lock_state nfs)
add_test(NAME prog_nfs4_lock_state COMMAND prog_nfs4_lock_state)
set_tests_properties(prog_nfs4_lock_state PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_tls_reconnect prog_tls_reconnect.c)
target_link_libraries(prog_tls_reconnect nfs)
add_test(NAME prog_tls_reconnect COMMAND prog_tls_reconnect)
set_tests_properties(prog_tls_reconnect PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_tls_handshake prog_tls_handshake.c)
target_link_libraries(prog_tls_handshake nfs ${SYSTEM_LIBRARIES})
add_test(NAME prog_tls_handshake COMMAND prog_tls_handshake)
set_tests_properties(prog_tls_handshake PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_nfs4_seq_refused prog_nfs4_seq_refused.c)
target_link_libraries(prog_nfs4_seq_refused nfs)
add_test(NAME prog_nfs4_seq_refused COMMAND prog_nfs4_seq_refused)

add_executable(prog_nfs4_cached_reply prog_nfs4_cached_reply.c)
target_link_libraries(prog_nfs4_cached_reply nfs)
add_test(NAME prog_nfs4_cached_reply COMMAND prog_nfs4_cached_reply)

add_executable(prog_udp_reply prog_udp_reply.c)
target_link_libraries(prog_udp_reply nfs)
add_test(NAME prog_udp_reply COMMAND prog_udp_reply)

add_executable(prog_nfs3_readdir_lookup prog_nfs3_readdir_lookup.c)
target_include_directories(prog_nfs3_readdir_lookup PRIVATE ../mount ../portmap)
target_link_libraries(prog_nfs3_readdir_lookup nfs)
add_test(NAME prog_nfs3_readdir_lookup COMMAND prog_nfs3_readdir_lookup)
set_tests_properties(prog_nfs3_readdir_lookup PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_readdir_names prog_readdir_names.c)
target_link_libraries(prog_readdir_names nfs)
add_test(NAME prog_readdir_names COMMAND prog_readdir_names)
set_tests_properties(prog_readdir_names PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_nfs4_op_status prog_nfs4_op_status.c)
target_link_libraries(prog_nfs4_op_status nfs)
add_test(NAME prog_nfs4_op_status COMMAND prog_nfs4_op_status)
set_tests_properties(prog_nfs4_op_status PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_nfs4_mount_rejected prog_nfs4_mount_rejected.c)
target_link_libraries(prog_nfs4_mount_rejected nfs)
add_test(NAME prog_nfs4_mount_rejected COMMAND prog_nfs4_mount_rejected)
set_tests_properties(prog_nfs4_mount_rejected PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_nfs3_nested_mount prog_nfs3_nested_mount.c)
target_include_directories(prog_nfs3_nested_mount PRIVATE ../mount)
target_link_libraries(prog_nfs3_nested_mount nfs)
add_test(NAME prog_nfs3_nested_mount COMMAND prog_nfs3_nested_mount)
set_tests_properties(prog_nfs3_nested_mount PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_remount prog_remount.c)
target_include_directories(prog_remount PRIVATE ../mount ../nfs4 ../portmap)
target_link_libraries(prog_remount nfs)
add_test(NAME prog_remount COMMAND prog_remount)
set_tests_properties(prog_remount PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_nfsstat prog_nfsstat.c)
target_include_directories(prog_nfsstat PRIVATE ../mount)
target_link_libraries(prog_nfsstat nfs)
add_test(NAME prog_nfsstat COMMAND prog_nfsstat)
set_tests_properties(prog_nfsstat PROPERTIES SKIP_RETURN_CODE 77)
