#!/bin/sh
# Boot the test VM under QEMU TCG with a CPU model lacking SSSE3/SSE4.
#   CPU=Opteron_G3 (default, AMD K10 like Athlon II)
set -e
IMG=${IMG:-/opt/vm/root.img}; BOOT=${BOOT:-/opt/sid/boot}; KV=${KV:-7.3.9-1-siduction-amd64}
CPU=${CPU:-Opteron_G3}
exec timeout ${TIMEOUT:-3600} qemu-system-x86_64 -machine q35 -accel tcg,thread=multi \
	-cpu "$CPU" -smp ${SMP:-4} -m 3G -nographic -no-reboot \
	-kernel "$BOOT/vmlinuz-$KV" -initrd "$BOOT/initrd.img-$KV" \
	-drive file="$IMG",format=raw,if=virtio,cache=unsafe \
	-append "root=/dev/vda rw console=ttyS0 init=/t/init.sh panic=-1 quiet loglevel=4 ${APPEND}"
