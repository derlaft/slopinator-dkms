# slopinator — SSSE3 / SSE4.1 / SSE4.2 emulation for x86-64-v1 CPUs

A Linux kernel module that lets programs built for **x86-64-v2** (SSSE3,
SSE4.1, SSE4.2, POPCNT) run on CPUs that lack those instructions, such as
the AMD Athlon II / Phenom II (K10). When such a program executes an
instruction the CPU doesn't have, the CPU raises #UD. The module catches the
#UD before the kernel turns it into SIGILL, emulates the instruction (and any
directly following unsupported ones), and resumes the program.

The emulator core is written in Rust (`rust/src`, `no_std`). It is compiled
with the kernel's codegen constraints into a single object, linked into the
module next to a small C glue file (`src/slopinator_main.c`). The kernel does
**not** need `CONFIG_RUST`.

Supported kernel: **Linux 7.3.9-1-siduction** (amd64). Other 7.3 kernels
built the same way will most likely work too; nothing else is tested.

## Install (one command)

On the target machine (siduction / Debian sid), from the source tree:

```bash
./scripts/build-deb.sh --install
```

The script:
- installs `debhelper`, `dh-dkms` and `dpkg-dev` if missing;
- builds `slopinator-dkms_*.deb`;
- installs it, which makes DKMS build the module for every installed kernel
  that has headers;
- loads the module.

The module is loaded automatically at boot (`/usr/lib/modules-load.d`).

Documentation is installed as man pages: `man 7 slopinator` (overview,
parameters, statistics, CPUID faking), `man 5 slopinator.conf` (module
options) and `man 1 slopinator-trapbench`.

Build requirements (pulled in by the package): `dkms`, `rustc`, `rust-src`,
`gcc`, `make`, and `linux-headers-$(uname -r)`. Keep the headers
meta-package for your kernel flavour installed, so DKMS can rebuild the module
for every new kernel. With rustup, either `rustup component add rust-src` or
build with `make RUSTC=/usr/bin/rustc`: the Rust `core` sources must match the
compiler version. The kernel's compiler
(`gcc-15` for siduction 7.3.9) is used automatically when installed.

Manual build without packaging:

```bash
make            # builds slopinator.ko for the running kernel
sudo insmod slopinator.ko
```

## What is emulated

| Set | Instructions |
|-----|--------------|
| SSSE3 | PSHUFB, PHADDW/D, PHADDSW, PMADDUBSW, PHSUBW/D, PHSUBSW, PSIGNB/W/D, PMULHRSW, PABSB/W/D, PALIGNR (XMM **and** MMX forms) |
| SSE4.1 | PBLENDVB, BLENDVPS/PD, PTEST, PMOVSX/ZX*, PMULDQ, PCMPEQQ, MOVNTDQA, PACKUSDW, PMINSB/SD/UW/UD, PMAXSB/SD/UW/UD, PMULLD, PHMINPOSUW, ROUNDPS/PD/SS/SD, BLENDPS/PD, PBLENDW, PEXTRB/W/D/Q, EXTRACTPS, PINSRB/D/Q, INSERTPS, DPPS, DPPD, MPSADBW |
| SSE4.2 | PCMPGTQ, PCMPESTRI/M, PCMPISTRI/M, CRC32 (all sizes) |
| other v2 | POPCNT, MOVBE |

Semantics follow the Intel SDM, including flags, MXCSR exception flags
(DAZ/FTZ, rounding modes, SIGFPE for unmasked exceptions), memory faults
(SIGSEGV with the right `si_addr`), FS/GS segment overrides, the trap flag
(single-stepping and debuggers), and 32-bit (compat-mode) processes. DPPS and
DPPD use the real SSE multiply/add unit with Intel's exact summation order.
POPCNT/MOVBE are only emulated if the CPU lacks them; K10 has POPCNT.

## Parameters

`/sys/module/slopinator/parameters/`, or set them in
`/etc/modprobe.d/slopinator.conf`:

- `max_batch` (default 32): emulate up to N consecutive unsupported
  instructions per trap. A loop body of several SSE4 instructions then costs
  one trap. `1` disables batching.
- `log_unhandled` (default 0): log (rate limited) #UD traps that were not
  emulated, i.e. instructions this module doesn't know (AVX etc.).
- `stats` (read-only): `traps`, `insns` (emulated), `slowpath`, `passed`
  (#UD left as SIGILL), `sigfpe`, `sigsegv`, `fpu_live` (SSE instructions
  emulated directly on the live registers) and `fpu_image` (traps that needed
  a full FPU state save/restore: MMX forms of SSSE3 only).
- `profile` (default 0) and `hot`: with `profile=1`, every 64th trap is
  sampled; `cat hot` lists the most frequent trapping sites (program, address,
  instruction bytes). Write anything to `hot` to clear it. Useful to see what
  a slow game is doing:

  ```bash
  echo 1 | sudo tee /sys/module/slopinator/parameters/profile
  # ... play for a minute ...
  cat /sys/module/slopinator/parameters/hot
  ```
- `fake_cpuid` (default 0, **experimental**, load-time only): see below.

## CPUID: programs that check before using SSE4

Many programs and games check CPUID and refuse to start, or pick a slower
code path, when SSE4.2 is not reported. Emulation alone does not change that.
It helps programs that just use the instructions: distro or self-built
`-march=x86-64-v2` binaries, games and engines that crash with "Illegal
instruction".

`fake_cpuid=1` (off by default, **experimental, not recommended for now**)
makes CPUID report SSSE3/SSE4.1/SSE4.2 on AMD family 10h–14h CPUs (Athlon II
is family 10h). It uses the CPUID override in MSR C001_1004, so it also covers
Wine/Proton and other software that executes CPUID directly. The original
value is restored on unload. Caveats:

- It is **untested on real hardware**: the test VMs can't emulate that MSR.
- It is system-wide (KVM guests are not affected: KVM intercepts CPUID).
- glibc then selects SSSE3/SSE4 variants of everyday functions. Even plain
  `memcpy` switches to an SSSE3 PALIGNR variant on K10, so every program
  traps constantly. With it, setting
  `GLIBC_TUNABLES=glibc.cpu.hwcaps=-SSSE3,-SSE4_1,-SSE4_2` is mandatory.
- It is not re-applied on the boot CPU after suspend/resume.
- While active, the module can't be unloaded: programs that cached the CPUID
  bits would crash with SIGILL. The override is undone before reboot and
  kexec, but not before a kdump crash kernel starts. Don't combine it with
  kdump.
- `/proc/cpuinfo` keeps showing the real flags. The kernel itself never uses
  the emulated instructions.

## Performance

Each trap costs an exception entry, FPU state save/restore and the emulation
itself. That is roughly 1–3 µs on a K10 with the default mitigations, compared
to about 1 ns for a native instruction. Batching amortizes the trap over
consecutive instructions.

Code that uses SSE4 only occasionally (startup checks, a few CRC32 or
PCMPxSTRx string calls, scattered ROUNDSS) runs essentially at full speed.
Code that runs SSE4 in its innermost hot loops becomes slow: emulated
software can't beat the hardware it is replacing.

The tests only ran under QEMU TCG, where timings are meaningless (the same
zstd benchmark varied by 2x between runs). There are no real Athlon II numbers
yet: check `stats` to see how many traps a game takes.

`mitigations=off` is not required. On family 10h it only drops the Spectre v2
retpolines, an estimated 10–15% of the trap cost. The VM tests pass with and
without it.

## First run on real hardware

```bash
grep -m1 'cpu family' /proc/cpuinfo        # 16 = K10
./scripts/build-deb.sh --install
dmesg | grep slopinator                    # "loaded (SSSE3/SSE4.1/SSE4.2/MOVBE emulation, batch 32)"
printf 'int main(){volatile unsigned x=5;return __builtin_ia32_crc32si(0,x)==0;}' |
	gcc -O1 -msse4.2 -x c - -o /tmp/t && /tmp/t; echo rc=$?   # rc=0, no "Illegal instruction"
cat /sys/module/slopinator/parameters/stats
```

If something fails, send:
- `dmesg | tail -100`
- `/var/lib/dkms/slopinator/0.1.0/build/make.log`
- the stats output
- for a game, its Proton log (`PROTON_LOG=1`)

To measure the real per-instruction cost on your machine, run
`slopinator-trapbench` (installed by the package; it compiles
`/usr/share/slopinator/trapbench.c` on first use). From a source tree:

```bash
gcc -O2 -o trapbench tests/bench/trapbench.c && ./trapbench
```

## Limitations

- **No AVX/AVX2/FMA/BMI.** x86-64-v3 is out of scope: there are no YMM
  registers to emulate them into.
- Misaligned 16-byte memory operands of legacy SSE instructions don't raise
  #GP; the emulator is lenient there.
- In 32-bit processes, instructions with a 16-bit address-size override
  (`67` prefix) are not emulated and stay SIGILL. Compilers don't emit them.
- An instruction that is both LOCK-prefixed and invalid stays SIGILL, as on
  real hardware.
- When a vector operand crosses into a not-present page, the instruction is
  completed in a deferred, sleepable context, so the page can be faulted in.
  This is correct but slower; it's counted as `slowpath`.

## Testing

`tests/` contains:

- `tests/fuzz`: a differential fuzzer. It runs random instructions with random
  operands and machine state (prefixes, REX, ModRM/SIB, segment overrides,
  MXCSR modes, MMX/x87 state) on a real SSE4.2 CPU and in the emulator core,
  and compares GPRs, flags, all XMM registers, MXCSR, x87/MMX state, memory
  and the signal raised.
  - Result: 0 mismatches in 64-bit (5M+ instructions) and 32-bit (4M+) mode
    on an Intel host.
  - It can record results on a real CPU and replay them elsewhere, and it can
    compare the in-kernel trap path against the userspace core.
- `tests/vm`: a QEMU harness. It boots the siduction 7.3.9 kernel on CPU
  models without SSSE3/SSE4 (Opteron_G3 = K10, with and without POPCNT, with
  and without XSAVE) and runs:
  - the SIGILL baseline without the module;
  - edge-case tests: slow path, SIGSEGV/SIGFPE delivery, trap flag, FS/GS,
    XMM preservation across signals and preemption;
  - multi-threaded signal stress;
  - replay of the real-CPU recordings;
  - kernel vs. userspace comparison;
  - a real v2 build of zstd (bit-exact output);
  - module unload with a clean dmesg.

QEMU TCG's own SSE floating-point flags are not bit-exact. DPPS/DPPD use the
(emulated) host SSE unit, so some of their MXCSR flags differ from the Intel
recording inside the VM. QEMU's native POPCNT also mishandles some prefix
combinations. Both are QEMU artifacts: the same instructions match on real
hardware.
