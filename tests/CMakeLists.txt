find_library(DL_LIBRARY dl)

set(TEST_PROGS prog_access
               prog_access2
               prog_chmod
               prog_chown
               prog_create
               prog_fchmod
               prog_fchown
               prog_fstat
               prog_ftruncate
               prog_lchmod
               prog_lchown
               prog_link
               prog_lseek
               prog_lstat
               prog_mkdir
               prog_mknod
               prog_mount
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
               prog_utimes)

foreach(TARGET ${TEST_PROGS})
  add_executable(${TARGET} ${TARGET}.c)
  target_link_libraries(${TARGET} nfs)
endforeach()

add_library(ld_timeout SHARED ld_timeout.c)
set_target_properties(ld_timeout PROPERTIES PREFIX "")
target_link_libraries(ld_timeout nfs ${DL_LIBRARY})

file(GLOB TESTS test_*.sh)

file(COPY functions.sh DESTINATION ${CMAKE_CURRENT_BINARY_DIR})

foreach(TEST ${TESTS})
  file(COPY ${TEST} DESTINATION ${CMAKE_CURRENT_BINARY_DIR})
  add_test(NAME ${TEST}
           COMMAND ${TEST}
           WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
endforeach()

add_executable(prog_sem_eintr prog_sem_eintr.c)
target_link_libraries(prog_sem_eintr nfs)
add_test(NAME prog_sem_eintr COMMAND prog_sem_eintr)
set_tests_properties(prog_sem_eintr PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_nfs3_read_reply prog_nfs3_read_reply.c)
target_link_libraries(prog_nfs3_read_reply nfs)
add_test(NAME prog_nfs3_read_reply COMMAND prog_nfs3_read_reply)

add_executable(prog_read_reconnect prog_read_reconnect.c)
target_link_libraries(prog_read_reconnect nfs)
add_test(NAME prog_read_reconnect COMMAND prog_read_reconnect)

add_executable(prog_tls_reconnect prog_tls_reconnect.c)
target_link_libraries(prog_tls_reconnect nfs)
add_test(NAME prog_tls_reconnect COMMAND prog_tls_reconnect)
set_tests_properties(prog_tls_reconnect PROPERTIES SKIP_RETURN_CODE 77)

add_executable(prog_nfs4_setattr_stateid prog_nfs4_setattr_stateid.c)
target_link_libraries(prog_nfs4_setattr_stateid nfs)
add_test(NAME prog_nfs4_setattr_stateid COMMAND prog_nfs4_setattr_stateid)
