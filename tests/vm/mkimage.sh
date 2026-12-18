#!/bin/sh
# Build an ext4 disk image from a prepared rootfs directory (see README).
set -e
ROOT=${1:-/opt/sid}; IMG=${2:-/opt/vm/root.img}
mkdir -p "$(dirname "$IMG")"
for m in proc dev work; do mountpoint -q "$ROOT/$m" && umount -l "$ROOT/$m"; done
rm -f "$IMG"
mkfs.ext4 -q -F -L root -d "$ROOT" "$IMG" 6G
