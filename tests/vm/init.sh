#!/bin/sh
# PID 1 inside the test VM; results go to the serial console as
# "RESULT <name>: PASS|FAIL".  Select tests with TESTS="..." on the kernel
# command line, comma separated (default: all).  BATCH=<n> sets max_batch.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev 2>/dev/null
mount -t tmpfs tmp /tmp
cd /t
R() { echo "RESULT $1: $2"; }
TESTS=$(echo "${TESTS:-nomod,load,edge,uprobe,chain,fuzz64,fuzz32,cmp64,cmp32,zstd,profile,stats,unload}" | tr , " ")
N=${FUZZN:-400000}

t_nomod() {
	./stress chain 1 10 >/dev/null 2>&1; rc=$?
	[ $rc = 132 ] && R nomod-sigill PASS || R nomod-sigill "FAIL rc=$rc"
}
t_load() {
	if modprobe slopinator max_batch=${BATCH:-32}; then R modprobe PASS; else
		R modprobe FAIL; dmesg | tail -20; echo o > /proc/sysrq-trigger; sleep 5; fi
	dmesg | grep slopinator
}
t_edge() { ./stress && R edge PASS || R edge FAIL; }
t_chain() {
	./stress chain 4 3000 > /tmp/chain.out 2>&1
	diff /tmp/chain.out chain.expected && R chain PASS || { cat /tmp/chain.out; R chain FAIL; }
}
SKIP=; grep -q -w popcnt /proc/cpuinfo && SKIP=popcnt
# Replay against results recorded on a real SSE4.2 CPU.  NOTE: QEMU TCG's
# SSE arithmetic doesn't model all MXCSR flags exactly, so DPPS/DPPD (which
# use the real MULPS/ADDPS unit) can differ under TCG; see cmp64/cmp32.
# TCG: DPPS/DPPD flags (above); popcnt when the CPU has it natively (QEMU's
# own popcnt, not the module, mishandles 66+REX.W).
TOL=dpps,dppd,$SKIP
t_fuzz64() {
	FUZZ_TOLERATE=$TOL ./fuzz64 $N 777 play rec64.bin >/tmp/f64 2>&1; rc=$?
	grep -v "REPLAY MISMATCH" /tmp/f64 | tail -12
	[ $rc = 0 ] && R fuzz64 PASS || { grep "REPLAY MISMATCH" /tmp/f64 | head -5; R fuzz64 FAIL; }
}
t_fuzz32() {
	FUZZ_TOLERATE=$TOL ./fuzz32 $N 778 play rec32.bin >/tmp/f32 2>&1; rc=$?
	grep -v "REPLAY MISMATCH" /tmp/f32 | tail -12
	[ $rc = 0 ] && R fuzz32 PASS || { grep "REPLAY MISMATCH" /tmp/f32 | head -5; R fuzz32 FAIL; }
}
# Compare mode: userspace copy of the Rust core vs. the kernel module (trap
# path), same (virtual) FPU => must agree bit-for-bit for every instruction.
# On CPUs with native POPCNT the module never sees it; skip it there (QEMU's
# own popcnt mishandles 66+REX.W).
t_cmp64() {
	FUZZ_SKIP=$SKIP ./fuzz64 ${CMPN:-200000} 4242 >/tmp/c64 2>&1; rc=$?
	grep -E "^(MISMATCH|\[)" /tmp/c64 | head -20; tail -1 /tmp/c64
	[ $rc = 0 ] && R cmp64 PASS || { grep -A30 MISMATCH /tmp/c64 | head -60; R cmp64 FAIL; }
}
t_cmp32() {
	FUZZ_SKIP=$SKIP ./fuzz32 ${CMPN:-200000} 4243 >/tmp/c32 2>&1; rc=$?
	grep -E "^(MISMATCH|\[)" /tmp/c32 | head -20; tail -1 /tmp/c32
	[ $rc = 0 ] && R cmp32 PASS || { grep -A30 MISMATCH /tmp/c32 | head -60; R cmp32 FAIL; }
}
t_zstd() {
	for l in 1 3 9; do ./zstd-v2 -q -$l -c data.bin | sha256sum | cut -c1-16; done > /tmp/z.out
	diff /tmp/z.out zstd.expected && R zstd-compress PASS || R zstd-compress FAIL
	./zstd-v2 -q -3 -c data.bin | ./zstd-v2 -q -d -c | cmp - data.bin && R zstd-roundtrip PASS || R zstd-roundtrip FAIL
	s0=$(date +%s%N); ./zstd-v1 -q -3 -c data.bin >/dev/null; s1=$(date +%s%N)
	./zstd-v2 -q -3 -c data.bin >/dev/null; s2=$(date +%s%N)
	echo "zstd -3 time: v1 $(( (s1-s0)/1000000 )) ms, v2 (emulated) $(( (s2-s1)/1000000 )) ms"
}
t_dump() { FUZZ_DUMP=${DUMPIT:-2} ./fuzz32 $((${DUMPIT:-2}+1)) 778 play rec32.bin | sed -n '/DUMP/,/fsw/p'; }
# uprobe on an emulated instruction: no stray SIGTRAP, every hit counted
t_uprobe() {
	T=/sys/kernel/tracing; mountpoint -q $T || mount -t tracefs nodev $T
	off=$(./stress uprobe-off)
	echo "p:slop/up /t/stress:$off" > $T/uprobe_events && echo 1 > $T/events/slop/up/enable || { R uprobe FAIL; return; }
	./stress uprobe 1000; rc=$?
	hits=$(awk '/up/ {print $NF}' $T/uprobe_profile)
	echo 0 > $T/events/slop/up/enable; echo > $T/uprobe_events
	echo "uprobe hits: $hits"
	[ $rc = 0 ] && [ "$hits" = 1000 ] && R uprobe PASS || R uprobe FAIL
}
t_profile() {
	P=/sys/module/slopinator/parameters
	echo 1 > $P/profile; echo > $P/hot
	./zstd-v2 -q -3 -c data.bin > /dev/null
	echo 0 > $P/profile; cat $P/hot | head -8
	grep -q "zstd-v2" $P/hot && R profile PASS || R profile FAIL
}
t_bench() { ./trapbench 20000; }
t_stats() { cat /sys/module/slopinator/parameters/stats | tr "\n" " "; echo; }
t_unload() {
	rmmod slopinator && R rmmod PASS || R rmmod FAIL
	if dmesg | grep -E "BUG:|WARNING:|Oops|Call Trace|general protection fault|Kernel panic|slopinator.*(fail|error)"; then
		R dmesg FAIL; else R dmesg PASS; fi
}

echo "=== CPU: $(grep -m1 'model name' /proc/cpuinfo)"
echo "=== flags: $(grep -m1 '^flags' /proc/cpuinfo | grep -o -w -E 'ssse3|sse4_1|sse4_2|popcnt|movbe|sse4a|xsave|xsaveopt|xsavec|xsaves|avx' | tr '\n' ' ')"
echo "=== kernel: $(uname -r)"
for t in $TESTS; do
	echo "=== $t"
	t_$t
done
echo "=== done"
echo o > /proc/sysrq-trigger
while :; do sleep 60; done
