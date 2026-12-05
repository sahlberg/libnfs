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

stop_share

exit 0
