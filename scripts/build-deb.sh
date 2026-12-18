#!/bin/sh
# Build the slopinator-dkms .deb and (with --install) install it, which also
# builds the module for all installed kernels via DKMS and loads it.
#   ./scripts/build-deb.sh --install
set -e
cd "$(dirname "$0")/.."
SUDO=; [ "$(id -u)" = 0 ] || SUDO=sudo
NEED="debhelper dh-dkms dpkg-dev"
missing=$(for p in $NEED; do dpkg -s "$p" >/dev/null 2>&1 || echo "$p"; done)
[ -z "$missing" ] || $SUDO apt-get install -y $missing
OUT=$(mktemp -d)
git archive --format=tar HEAD 2>/dev/null | tar -x -C "$OUT" || cp -r . "$OUT"
(cd "$OUT" && dpkg-buildpackage -b -us -uc >/dev/null)
DEB=$(ls "$OUT"/../slopinator-dkms_*_all.deb | tail -1)
cp "$DEB" .
echo "built: $(basename "$DEB")"
if [ "$1" = "--install" ]; then
	$SUDO apt-get install -y "./$(basename "$DEB")"
	$SUDO modprobe -r slopinator 2>/dev/null || true
	$SUDO modprobe slopinator && echo "slopinator loaded"
fi
