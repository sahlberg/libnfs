#!/bin/sh
#
# List a directory over RDMA with a readdir-buffer larger than the 64K that
# libnfs sets aside for the reply to each call.
#
# This runs over software iWARP on a dummy network device. It is skipped if the
# kernel has no siw or can not serve NFS over RDMA.

. ./functions.sh

FILES=2000
ADDR=192.0.2.1

stop_rdma() {
    sudo exportfs -u "${ADDR}:${TESTDIR}" 2>/dev/null
    sudo rdma link delete siw_libnfs 2>/dev/null
    sudo ip link delete libnfs0 2>/dev/null
    stop_share
}

echo "NFSv${VERS} opendir test over RDMA."

start_share

sudo modprobe -a siw rpcrdma rdma_ucm 2>/dev/null
if ! sudo ip link add libnfs0 type dummy 2>/dev/null ||
   ! sudo ip addr add "${ADDR}/32" dev libnfs0 ||
   ! sudo ip link set libnfs0 up ||
   ! sudo rdma link add siw_libnfs type siw netdev libnfs0 2>/dev/null; then
    echo "Skipping, software iWARP is not available."
    stop_rdma
    exit 0
fi
grep "^rdma 20049$" /proc/fs/nfsd/portlist >/dev/null 2>&1 ||
    echo "rdma 20049" | sudo tee /proc/fs/nfsd/portlist >/dev/null 2>&1
if ! sudo grep "^rdma 20049$" /proc/fs/nfsd/portlist >/dev/null 2>&1; then
    echo "Skipping, the server does not do NFS over RDMA."
    stop_rdma
    exit 0
fi
sudo exportfs -o rw,insecure,no_root_squash "${ADDR}:${TESTDIR}"

mkdir "${TESTDIR}/subdir"
(cd "${TESTDIR}/subdir" &&
 seq -f "a_file_name_that_is_long_enough_to_fill_the_reply_%05g" ${FILES} | xargs touch)

for SIZE in 8192 65536 262144 1048576; do
    echo -n "List ${FILES} files with readdir-buffer=${SIZE} ... "
    ./prog_opendir "nfs://${ADDR}${TESTDIR}/?version=${VERS}&proto=rdma&readdir-buffer=${SIZE}" "." "subdir" > "${TESTDIR}/output" || failure
    [ `sort -u "${TESTDIR}/output" | wc -l` -eq ${FILES} ] || failure
    success
done

stop_rdma

exit 0
