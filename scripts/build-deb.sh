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
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
mkdir "$TMP/src"
if [ -d .git ] && command -v git >/dev/null; then
	git ls-files -z | tar --null -T - -cf - | tar -x -C "$TMP/src"   # working tree, tracked files
else
	tar --exclude=./rust/target --exclude=./.git -cf - . | tar -x -C "$TMP/src"
fi
(cd "$TMP/src" && dpkg-buildpackage -b -us -uc >"$TMP/build.log" 2>&1) || { tail -30 "$TMP/build.log"; exit 1; }
DEB=$(ls "$TMP"/slopinator-dkms_*_all.deb)
cp "$DEB" .
echo "built: $(basename "$DEB")"
if [ "$1" = "--install" ]; then
	[ -e "/lib/modules/$(uname -r)/build" ] || $SUDO apt-get install -y "linux-headers-$(uname -r)"
	$SUDO apt-get install -y --no-install-recommends "./$(basename "$DEB")"
	$SUDO modprobe -r slopinator 2>/dev/null || true
	$SUDO modprobe slopinator && echo "slopinator loaded"
fi
