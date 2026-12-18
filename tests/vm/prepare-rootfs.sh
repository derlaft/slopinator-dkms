#!/bin/sh
# (Re)install the module into the sid rootfs via DKMS and copy test payload.
set -e
ROOT=${ROOT:-/opt/sid}; KV=${KV:-7.3.9-1-siduction-amd64}; SRC=$(cd "$(dirname "$0")/../.." && pwd)
V=0.1.0
mountpoint -q $ROOT/proc || mount -t proc proc $ROOT/proc
mountpoint -q $ROOT/dev || mount --bind /dev $ROOT/dev
rm -rf $ROOT/usr/src/slopinator-$V; mkdir -p $ROOT/usr/src/slopinator-$V/rust
cp -r $SRC/Kbuild $SRC/Makefile $SRC/dkms.conf $SRC/include $SRC/src $ROOT/usr/src/slopinator-$V/
cp -r $SRC/rust/src $SRC/rust/kbuild $ROOT/usr/src/slopinator-$V/rust/
chroot $ROOT sh -c "dkms remove -m slopinator -v $V --all >/dev/null 2>&1; dkms install -m slopinator -v $V -k $KV"
cp $SRC/tests/vm/init.sh $ROOT/t/
