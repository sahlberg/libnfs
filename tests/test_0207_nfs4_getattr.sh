#!/bin/sh

. ./functions.sh

echo "NFSv${VERS} nfs4_getattr() tests."

start_share

dd if=/dev/zero of=testdata/testfile count=1 bs=32768 2>/dev/null
mkdir "${TESTDIR}/subdir"
dd if=/dev/zero of="${TESTDIR}/subdir/file" count=1 bs=512 2>/dev/null
ln -s testfile "${TESTDIR}/link"
ln -s subdir "${TESTDIR}/dirlink"

if [ "${VERS}" = "3" ]; then
    echo -n "test nfs4_getattr() is refused for NFSv3 ... "
    ./prog_nfs4_getattr "${TESTURL}/?version=${VERS}" "." /testfile > "${TESTDIR}/output" 2>&1 && failure
    grep "only supported for NFSv4" "${TESTDIR}/output" >/dev/null || failure
    success

    stop_share
    exit 0
fi

echo -n "test nfs4_getattr() ... "
./prog_nfs4_getattr "${TESTURL}/?version=${VERS}" "." /testfile > "${TESTDIR}/output" || failure
success

echo -n "test nfs4_getattr() type of a regular file ... "
grep "^type:1$" "${TESTDIR}/output" >/dev/null || failure
success

echo -n "test nfs4_getattr() change attribute ... "
grep "^change:present$" "${TESTDIR}/output" >/dev/null || failure
success

echo -n "test nfs4_getattr() size ... "
grep "^size:32768$" "${TESTDIR}/output" >/dev/null || failure
success

echo -n "test nfs4_getattr() change and owner ... "
./prog_nfs4_getattr "${TESTURL}/?version=${VERS}" "." /testfile change,owner > "${TESTDIR}/output" || failure
grep "^owner:." "${TESTDIR}/output" >/dev/null || failure
success

echo -n "test nfs4_getattr() type of a directory ... "
./prog_nfs4_getattr "${TESTURL}/?version=${VERS}" "." /subdir > "${TESTDIR}/output" || failure
grep "^type:2$" "${TESTDIR}/output" >/dev/null || failure
success

echo -n "test nfs4_getattr() does not follow a symlink as last component ... "
./prog_nfs4_getattr "${TESTURL}/?version=${VERS}" "." /link > "${TESTDIR}/output" || failure
grep "^type:5$" "${TESTDIR}/output" >/dev/null || failure
success

echo -n "test nfs4_getattr() follows a symlink to a directory in the path ... "
./prog_nfs4_getattr "${TESTURL}/?version=${VERS}" "." /dirlink/file > "${TESTDIR}/output" || failure
grep "^type:1$" "${TESTDIR}/output" >/dev/null || failure
grep "^size:512$" "${TESTDIR}/output" >/dev/null || failure
success

echo -n "test nfs4_getattr() on a missing file ... "
./prog_nfs4_getattr "${TESTURL}/?version=${VERS}" "." /no-such-file >/dev/null 2>&1 && failure
success

stop_share

exit 0
