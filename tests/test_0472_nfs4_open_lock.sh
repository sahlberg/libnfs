#!/bin/sh

. ./functions.sh

echo "NFSv${VERS} open and lock tests."

if [ "${VERS}" = "3" ]; then
    echo "Not applicable to NFSv3. Skipping test"
    exit 0
fi

start_share

echo -n "test locking to the end of the file ... "
touch "${TESTDIR}/lockfile"
./prog_nfs4_open_lock "${TESTURL}/?version=${VERS}" /lockfile lock || failure
success

echo -n "test writing to a file in a directory we can not write to ... "
touch "${TESTDIR}/file"
chmod 666 "${TESTDIR}/file"
chmod 755 "${TESTDIR}"
./prog_nfs4_open_lock "${TESTURL}/?version=${VERS}&uid=65534&gid=65534" /file write || failure
success

echo -n "test writing to a file we can not write to ... "
chmod 444 "${TESTDIR}/file"
./prog_nfs4_open_lock "${TESTURL}/?version=${VERS}&uid=65534&gid=65534" /file write 2>/dev/null && failure
success

echo -n "test creating a read-only file and writing to it ... "
chmod 777 "${TESTDIR}"
./prog_nfs4_open_lock "${TESTURL}/?version=${VERS}&uid=65534&gid=65534" /new create || failure
success

stop_share

exit 0
