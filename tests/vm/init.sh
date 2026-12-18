#!/bin/sh
# PID 1 inside the test VM. Prints results to the serial console.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev 2>/dev/null
mount -t tmpfs tmp /tmp
cd /t
R() { echo "RESULT $1: $2"; }
echo "=== CPU: $(grep -m1 'model name' /proc/cpuinfo)"
echo "=== flags: $(grep -m1 '^flags' /proc/cpuinfo | grep -o -w -E 'ssse3|sse4_1|sse4_2|popcnt|sse4a|xsave|xsaveopt|xsavec|xsaves|avx' | tr '\n' ' ')"
echo "=== kernel: $(uname -r)"

echo "=== without module (instructions must #UD -> SIGILL)"
./stress chain 1 10 >/dev/null 2>&1; rc=$?
[ $rc = 132 ] && R nomod-sigill PASS || R nomod-sigill "FAIL rc=$rc"

echo "=== loading module"
modprobe slopinator max_batch=${BATCH:-32} && R modprobe PASS || R modprobe FAIL
dmesg | grep slopinator

echo "=== edge cases"
./stress && R edge PASS || R edge FAIL

echo "=== chain (4 threads, SIGPROF every ms)"
./stress chain 4 3000 > /tmp/chain.out 2>&1
diff /tmp/chain.out chain.expected && R chain PASS || { cat /tmp/chain.out; R chain FAIL; }

echo "=== fuzz replay 64-bit"
[ $rc = 0 ] && R fuzz64 PASS || { head -30 /tmp/f64; R fuzz64 FAIL; }

echo "=== fuzz replay 32-bit (compat mode)"
./fuzz32 400000 778 play rec32.bin >/tmp/f32 2>&1; rc=$?; tail -1 /tmp/f32
[ $rc = 0 ] && R fuzz32 PASS || { head -30 /tmp/f32; R fuzz32 FAIL; }

echo "=== zstd built with -march=x86-64-v2"
for l in 1 3 9; do ./zstd-v2 -q -$l -c data.bin | sha256sum | cut -c1-16; done > /tmp/z.out
diff /tmp/z.out zstd.expected && R zstd-compress PASS || R zstd-compress FAIL
./zstd-v2 -q -3 -c data.bin | ./zstd-v2 -q -d -c | cmp - data.bin && R zstd-roundtrip PASS || R zstd-roundtrip FAIL
s0=$(date +%s%N); ./zstd-v1 -q -3 -c data.bin >/dev/null; s1=$(date +%s%N); ./zstd-v2 -q -3 -c data.bin >/dev/null; s2=$(date +%s%N)
echo "zstd -3 time: v1 $(( (s1-s0)/1000000 )) ms, v2 (emulated) $(( (s2-s1)/1000000 )) ms"

echo "=== stats"
cat /sys/module/slopinator/parameters/stats

echo "=== unload"
rmmod slopinator && R rmmod PASS || R rmmod FAIL
if dmesg | grep -E -i "BUG|WARNING:|Oops|Call Trace|general protection|panic" ; then R dmesg FAIL; else R dmesg PASS; fi
echo "=== done"
echo o > /proc/sysrq-trigger
sleep 5
