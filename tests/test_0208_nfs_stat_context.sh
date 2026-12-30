#!/bin/sh

. ./functions.sh

echo "NFSv${VERS} nfs-stat --context tests."

start_share

touch "${TESTDIR}/testfile"

if [ "${VERS}" = "4.2" ]; then
    # The share is not exported with security_label
    EXPECTED="The server has no security label"
else
    EXPECTED="requires NFSv4.2"
fi

echo -n "test nfs-stat --context without a security label ... "
../utils/nfs-stat --context "${TESTURL}/testfile?version=${VERS}" > "${TESTDIR}/output" 2>&1 && failure
grep "${EXPECTED}" "${TESTDIR}/output" >/dev/null || failure
success

stop_share

exit 0
