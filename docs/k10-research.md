# AMD K10 (Athlon II, family 10h) research notes

Research done during development (December 2026). **[V]** = verified against
kernel source, AMD microcode blobs from Debian, the RUB-SysSec tooling or
InstLatx64 dumps. **[mem]** = from memory: the agent's direct fetches of
agner.org, arxiv.org and usenix.org were blocked, so the Agner Fog figures and
paper details are not re-checked.

## 1. Hidden or partial SSSE3/SSE4/MOVBE on K10?

- **No evidence any exist.** Opcode-space scans
  ([Domas, BH17](https://www.blackhat.com/docs/us-17/wednesday/us-17-Domas-Breaking-The-x86-ISA-wp.pdf))
  report no hidden 0F38/0F3A opcodes on K10. AMD's first SSSE3 parts were
  Bobcat and Bulldozer **[mem]**.
- **What K10 reports [V]**, from the InstLatx64 dumps for Propus/Rana
  (`AuthenticAMD0100F52_K10_Rana_InstLatX64.txt`) and Regor: SSE3, SSE4A, ABM
  (POPCNT/LZCNT), MISALIGNSSE, 3DNow!, FP128. No SSSE3, PCLMUL, ERMS or SMAP.
- **CPUID override MSRs C001_1004/1005** only change what CPUID *reports*;
  they enable nothing in hardware. The kernel itself clears the RDRAND bit
  there (`arch/x86/kernel/cpu/amd.c:838`) [V]. `fake_cpuid` uses this MSR.

## 2. Microcode: can it be read, and could it add the instructions?

Background:
- Koppe et al., "Reverse Engineering x86 Processor Microcode", USENIX
  Security 2017:
  - <https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/koppe>
  - <https://ar5iv.labs.arxiv.org/html/1910.00948>
- Follow-up, ACM CCS 2018: "An Exploratory Analysis of Microcode as a Building
  Block for System Defenses":
  <https://www.syssec.rub.de/research/publications/constructive-microcode/>
- Code: <https://github.com/RUB-SysSec/Microcode>
- Summary: <https://argp.github.io/2017/09/14/re-x86-microcode>

### (a) Reading the microcode

- **K10 microcode updates are not signed or encrypted [V].** Checked by
  downloading `amd64-microcode_3.20261118.1` from deb.debian.org and parsing
  `microcode_amd.bin`.
  - The header checksum is just the 32-bit sum of the body dwords. It was
    recomputed and matches for all 12 family-10h patches.
  - The body is only scrambled: dword swaps and rotates
    (`ucodeapi/ucode.py:get_crypt` in the RUB tooling).
  - Each patch holds 64 header bytes, 32 "triads" (96 micro-ops in total)
    and 8 match-register slots.
- **Patches for Athlon II [V]:** Regor 100F62 gets `010000c7`. 100F43/53/63
  get `010000c8`. 100F52 has no patch.
- **Both patches were disassembled with the RUB tooling [V]:**
  - `010000c8` uses 3 of 8 match registers (0xc10, 0x355, 0x351); `010000c7`
    uses 4.
  - Each fills about 12 of its 32 triads.
  - Many micro-ops decode as "NA", meaning their semantics are not
    reverse-engineered.
- **The microcode ROM itself can't be read from software**, as far as
  published work goes. Koppe et al. got the ROM contents by imaging the
  delayered die (K8) **[mem]**; the repo's `shrd-hook.rtl` uses bits "from
  the ROM readout" [V].
- The loaded patch *level* can be read (MSR 0x8B), but not the patch RAM
  contents **[mem]**.

### (b) Could a custom patch make K10 execute SSSE3/SSE4?

- **Match registers only redirect existing microcoded ("vector-path") ROM
  entry points.** The decoder rejects the 0F38/0F3A opcodes before any
  microcode entry exists for them, so "PSHUFB" itself can't be hooked.
- **The RUB team's "custom instructions" reused an existing microcoded
  opcode** (BOUND, 32-bit mode only). They found its ROM address by
  brute-force hooking every ROM location (`locate_bound.py`, `angry_os`) [V].
- **The only theoretical route** is a hook on the microcode that delivers #UD,
  if such a routine exists (unknown). It would use `writepc` to jump straight
  into a user-mode handler, skipping the kernel, like their Firefox SHRD
  trojan. Problems:
  - The address can only be found by blind brute force, with hangs along
    the way.
  - The hook must leave the kernel's own `ud2` (BUG/WARN) alone.
  - Only integer micro-op registers are known; no known way to reach the
    XMM registers. Emulating the instructions inside microcode is out.
  - The 96 micro-op slots are shared with AMD's errata fixes, which would
    have to be merged, and many of those ops are undecoded.
  - Their work ran in 32-bit mode on their own minimal OS. Nothing is
    published for 64-bit Linux user space.
- **Loading on Linux 7.3 [V]:**
  - `arch/x86/kernel/cpu/microcode/amd.c` still accepts family 10h (2048-byte
    patch limit). The SHA-256 check applies only to families 17h/19h/1Ah
    (`cpu_has_entrysign`).
  - A patch must match the CPU's equivalence ID and have a higher revision.
  - The RUB `updatedriver` patch force-loads any file; a module could also
    write MSR 0xC0010020 directly.
  - Whether late loading is enabled on the target kernel was not confirmed.

### (c) Verdict: not feasible for this project

- It would be a months-long research effort, with frequent hangs or silent
  corruption while searching for addresses.
- The CPU can't be bricked: microcode patches are volatile and gone after a
  reset.
- Even a success would only be a #UD→user-mode redirect (saving the kernel
  part of the trap), not native instructions.

## 3. Costs on K10

Measured [V] (InstLatx64, Rana/Regor):

| Operation | Cycles |
|---|---|
| LDMXCSR (throughput) | 10 |
| STMXCSR (throughput) | 11 |
| LDMXCSR + STMXCSR | 26.5 |
| MOVD xmm→r32 (throughput) | 1 |
| xmm→gpr→xmm round trip (latency) | ~11.5 |
| PEXTRW + PINSRW round trip | ~17 |
| MOVDQA store→load | ~18 |
| LFENCE / MFENCE | 5 / 33 |
| CPUID | 53–149 |
| RDTSC | ~60 |
| POPCNT (latency) | 2 |
| EXTRQ / INSERTQ | 2 / 5–6 |

From memory **[mem]**:
- FXSAVE ~30–80 and FXRSTOR ~70–110 cycles (older AMD guide: 31/68). The
  live-register path now avoids both.
- Interrupt delivery + IRETQ roughly 150–300 cycles.

Other facts:
- **No ERMS/FSRM [V].** `copy_from_user` uses the non-`rep movsb` path; for
  16–32 bytes that is only tens of cycles. STAC/CLAC are patched out (no
  SMAP).
- **Mitigations [V].** Family 10h is whitelisted against Meltdown, SSB, MDS,
  SWAPGS and BHI, and is not on the RETBLEED/SRSO lists
  (`arch/x86/kernel/cpu/common.c:1235`, 1339–1344). So `mitigations=off` only
  removes retpolines on indirect calls and the Spectre v1 barriers: a few tens
  of cycles per trap.

## 4. Using native SSE2 inside the emulator

- Moving data between the integer and SSE units costs ~10–18 cycles [V].
  That is small next to a trap of 1000+ cycles; keeping data in GPRs/memory,
  as the core does, is fine.
- Native SSE2 versions would only pay off for the heavy instructions:
  - PCMPxSTRx: comparison matrix via PCMPEQB/PCMPGTB + PMOVMSKB.
  - PSHUFB: the scalar version with 16 lookups is already cheap.
  - CRC32: there is no PCLMUL on K10 [V], so it stays table-driven.
- ROUNDxx via conversion tricks needs care with |x| ≥ 2^23, NaN, −0 and
  precision-flag suppression. Correctness risk, little gain.

## Actionable vs. not

Actionable:
1. `mitigations=off`: a small gain, tens of cycles per trap.
2. Measure the real trap cost on the target (`tests/bench/trapbench.c`)
   before micro-optimizing further.
3. Optional: SSE2 or table-driven fast paths for PCMPxSTRx/CRC32, if profiles
   show them dominating.
4. Correctness note: K10 supports misaligned SSE mode (MXCSR.MM, CPUID
   MisAlignSse [V]). The emulator not raising #GP for misaligned 16-byte
   operands is harmless on this CPU family.

Not actionable:
- Hidden instructions: none known.
- CPUID MSRs: reporting only.
- DE_CFG/IC_CFG/BU_CFG: no known trap/redirect function. The family 10h BKDG
  (#31116) is where this would be confirmed **[mem]**.
- IBS: profiling only.
- SVM #UD intercept: dearer than a native #UD **[mem]**.
- SSE4a/3DNow!: marginal.
- Nothing makes #UD itself cheaper.
- Custom microcode: see 2(c).

## Sources

- Koppe et al., USENIX Security '17 (links above);
  <https://github.com/RUB-SysSec/Microcode>
- <https://github.com/InstLatx64/InstLatx64> (K10 Rana/Regor dumps)
- Debian `amd64-microcode` (family 10h patches in `microcode_amd.bin`)
- [AMD Family 10h Software Optimization Guide #40546](https://ftp.icm.edu.pl/packages/NetBSD/misc/cegger/hw_manuals/amd/sw_optimization_f10_40546.pdf)
- [Agner Fog instruction tables](https://www.agner.org/optimize/instruction_tables.pdf)
  (not fetched)
- Linux 7.3: `arch/x86/kernel/cpu/microcode/amd.c`,
  `arch/x86/kernel/cpu/common.c`, `arch/x86/kernel/cpu/amd.c`,
  `arch/x86/include/asm/msr-index.h`
