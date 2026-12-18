// SPDX-License-Identifier: GPL-2.0
/*
 * slopinator - run SSSE3 / SSE4.1 / SSE4.2 code on x86-64 CPUs without them.
 *
 * User space executing an unsupported instruction raises #UD.  The kernel's
 * #UD handler calls the die notifier chain (notify_die(DIE_TRAP)) before it
 * sends SIGILL; we hook that chain, emulate the instruction with the Rust
 * core (rust/src) and tell the kernel the trap was handled.
 *
 * Fast path (in the notifier, IRQs off, may not sleep):
 *   user memory is accessed with the *_nofault helpers; consecutive
 *   emulatable instructions are executed in one trap ("batching").
 * Slow path (task_work, before returning to user, may sleep):
 *   used when the fast path hit a not-present page; faults pages in and
 *   delivers SIGSEGV for real faults.
 *
 * FPU: kernel_fpu_begin() saves the task's live FPU registers into its
 * fpstate and sets TIF_NEED_FPU_LOAD, so the in-memory image is
 * authoritative and is restored on the way back to user space.  We edit that
 * image (legacy FXSAVE region; XSTATE_BV fixed up when XSAVE is used).
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kdebug.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/percpu.h>
#include <linux/ratelimit.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task_stack.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <linux/cpuhotplug.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/uprobes.h>
#include <linux/reboot.h>
#include <linux/smp.h>

#include <asm/cpufeature.h>
#include <asm/debugreg.h>
#include <asm/cpuid/api.h>
#include <asm/fpu/api.h>
#include <asm/fpu/types.h>
#include <asm/msr.h>
#include <asm/processor.h>
#include <asm/ptrace.h>
#include <asm/trapnr.h>

#include "../include/slopemu.h"

MODULE_DESCRIPTION("SSSE3/SSE4.1/SSE4.2 instruction emulator for older x86-64 CPUs");
MODULE_LICENSE("GPL");
MODULE_VERSION("0.1.0");

static int max_batch = 32;
module_param(max_batch, int, 0644);
MODULE_PARM_DESC(max_batch, "Max consecutive instructions emulated per trap (1 = no batching)");

static bool log_unhandled;
module_param(log_unhandled, bool, 0644);
MODULE_PARM_DESC(log_unhandled, "Log (rate limited) user #UD traps that are not emulated");

static bool fake_cpuid;
module_param(fake_cpuid, bool, 0444);
MODULE_PARM_DESC(fake_cpuid, "EXPERIMENTAL, AMD family 10h-14h: make CPUID report SSSE3/SSE4.1/SSE4.2 system-wide (pins the module)");

/* ------------------------------------------------------------ stats --- */

enum {
	ST_TRAPS,	/* #UD traps that we handled */
	ST_INSNS,	/* instructions emulated */
	ST_SLOW,	/* slow path (task_work) runs */
	ST_PASS,	/* #UD traps passed on (SIGILL) */
	ST_FPE,		/* SIGFPE delivered */
	ST_SEGV,	/* SIGSEGV delivered */
	ST_LIVE,	/* SSE instructions emulated on the live registers */
	ST_IMAGE,	/* traps that needed a full FPU save/restore */
	ST_NR
};
static const char *const st_names[ST_NR] = {
	"traps", "insns", "slowpath", "passed", "sigfpe", "sigsegv",
	"fpu_live", "fpu_image"
};
static DEFINE_PER_CPU(u64, slop_stats[ST_NR]);
#define STAT_ADD(i, n) this_cpu_add(slop_stats[i], (n))

static int stats_get(char *buf, const struct kernel_param *kp)
{
	int len = 0;

	for (int i = 0; i < ST_NR; i++) {
		u64 sum = 0;
		int cpu;

		for_each_possible_cpu(cpu)
			sum += per_cpu(slop_stats[i], cpu);
		len += sysfs_emit_at(buf, len, "%s %llu\n", st_names[i], sum);
	}
	return len;
}

static const struct kernel_param_ops stats_ops = { .get = stats_get };
module_param_cb(stats, &stats_ops, NULL, 0444);
MODULE_PARM_DESC(stats, "Emulation statistics");

/* -------------------------------------------------------- profiler --- */

/*
 * Optional trap profiler: with profile=1 every 64th trap records (comm, ip,
 * code bytes) in a ring; reading "hot" lists the most frequent sites.  Off
 * by default; when off it costs one predictable branch per trap.
 */
static bool profile;
module_param(profile, bool, 0644);
MODULE_PARM_DESC(profile, "Sample trapping instructions (see the hot parameter)");

#define PROF_N 2048
#define PROF_EVERY 64
struct prof_ent {
	u64 ip;
	char comm[TASK_COMM_LEN];
	u8 code[8];
};
static struct prof_ent prof_ring[PROF_N];
static atomic_t prof_idx = ATOMIC_INIT(0);
static DEFINE_PER_CPU(u32, prof_tick);

static void prof_sample(u64 ip, const u8 *code, size_t n)
{
	struct prof_ent *e;

	if (likely(!READ_ONCE(profile)) || (this_cpu_inc_return(prof_tick) % PROF_EVERY))
		return;
	e = &prof_ring[(unsigned int)atomic_inc_return(&prof_idx) % PROF_N];
	e->ip = ip;
	memcpy(e->comm, current->comm, TASK_COMM_LEN);
	memset(e->code, 0, sizeof(e->code));
	memcpy(e->code, code, min_t(size_t, n, sizeof(e->code)));
}

static int prof_cmp(const void *a, const void *b)
{
	const struct prof_ent *x = a, *y = b;
	int c = memcmp(x->comm, y->comm, TASK_COMM_LEN);

	if (c)
		return c;
	return x->ip < y->ip ? -1 : x->ip > y->ip;
}

static int hot_get(char *buf, const struct kernel_param *kp)
{
	struct prof_ent *v;
	u32 *cnt;
	int n = min_t(int, atomic_read(&prof_idx), PROF_N), u = 0, len = 0;

	if (!n)
		return sysfs_emit(buf, "no samples (echo 1 > /sys/module/slopinator/parameters/profile)\n");
	v = kvmalloc_array(n, sizeof(*v), GFP_KERNEL);
	cnt = kvmalloc_array(n, sizeof(*cnt), GFP_KERNEL);
	if (!v || !cnt) {
		kvfree(v);
		kvfree(cnt);
		return -ENOMEM;
	}
	memcpy(v, prof_ring, n * sizeof(*v));
	sort(v, n, sizeof(*v), prof_cmp, NULL);
	for (int i = 0; i < n; i++) {	/* unique sites, counted */
		if (u && !prof_cmp(&v[u - 1], &v[i])) {
			cnt[u - 1]++;
			continue;
		}
		v[u] = v[i];
		cnt[u++] = 1;
	}
	len += sysfs_emit_at(buf, len, "%d samples (1 per %d traps), %d sites; top:\n", n, PROF_EVERY, u);
	for (int k = 0; k < 30 && len < PAGE_SIZE - 128; k++) {
		int best = -1;

		for (int i = 0; i < u; i++)
			if (cnt[i] && (best < 0 || cnt[i] > cnt[best]))
				best = i;
		if (best < 0)
			break;
		len += sysfs_emit_at(buf, len, "%5u %-16.16s %016llx %8ph\n", cnt[best],
				     v[best].comm, v[best].ip, v[best].code);
		cnt[best] = 0;
	}
	kvfree(v);
	kvfree(cnt);
	return len;
}

static int hot_set(const char *val, const struct kernel_param *kp)
{
	atomic_set(&prof_idx, 0);	/* any write clears the samples */
	return 0;
}

static const struct kernel_param_ops hot_ops = { .get = hot_get, .set = hot_set };
module_param_cb(hot, &hot_ops, NULL, 0644);
MODULE_PARM_DESC(hot, "Most frequent trapping sites (needs profile=1); write to clear");

/* ---------------------------------------------- core callbacks (C ABI) --- */

struct slop_cb {
	bool sleepable;
};

/*
 * Atomic-context user read (the fast path: IRQs off, in the trapping task's
 * own mm).  What copy_from_user_nofault() does, inline and without the
 * parts that don't apply here (NMI mm check, hardened usercopy on our own
 * stack buffers): masked user pointer (an address past the user range
 * becomes one that faults), page faults disabled so a not-present page just
 * fails, and 8-byte loads.  Sizes are at most 32 bytes.
 */
static __always_inline int read_user_atomic(void *dst, u64 addr, size_t len)
{
	const u8 __user *p = (const u8 __user *)(unsigned long)addr;
	u8 *d = dst;
	size_t i = 0;

	pagefault_disable();
	p = masked_user_access_begin(p);
	for (; i + 8 <= len; i += 8) {
		u64 v;

		unsafe_get_user(v, (const u64 __user *)(p + i), fault);
		memcpy(d + i, &v, 8);
	}
	for (; i < len; i++)
		unsafe_get_user(d[i], p + i, fault);
	user_access_end();
	pagefault_enable();
	return 0;
fault:
	user_access_end();
	pagefault_enable();
	return -EFAULT;
}

int slop_read_mem(void *cb, u64 addr, void *dst, size_t len)
{
	const void __user *p = (const void __user *)(unsigned long)addr;

	if (((struct slop_cb *)cb)->sleepable)
		return copy_from_user(dst, p, len) ? -EFAULT : 0;
	return read_user_atomic(dst, addr, len);
}

int slop_write_mem(void *cb, u64 addr, const void *src, size_t len)
{
	void __user *p = (void __user *)(unsigned long)addr;

	if (((struct slop_cb *)cb)->sleepable)
		return copy_to_user(p, src, len) ? -EFAULT : 0;
	return copy_to_user_nofault(p, src, len) ? -EFAULT : 0;
}

/*
 * We run in the context of the trapping task, in the kernel.  The user FS
 * base is still live in MSR_FS_BASE (the kernel doesn't use FS); the user
 * GS base was swapped into MSR_KERNEL_GS_BASE on entry (SWAPGS or FRED).
 * Both are reloaded on context switch, so this is valid in task_work too.
 * In compat mode these MSRs hold the base of the loaded FS/GS descriptor.
 */
u64 slop_seg_base(void *cb, u32 seg)
{
	u64 v = 0;

	if (seg == 4)
		rdmsrq(MSR_FS_BASE, v);
	else if (seg == 5)
		rdmsrq(MSR_KERNEL_GS_BASE, v);
	return v;
}

void slop_rust_panic(void)
{
	panic("slopinator: Rust core panicked");
}

/* ------------------------------------------------------- helpers --- */

static void regs_to_slop(const struct pt_regs *regs, struct slop_regs *sr)
{
	sr->gpr[0] = regs->ax;
	sr->gpr[1] = regs->cx;
	sr->gpr[2] = regs->dx;
	sr->gpr[3] = regs->bx;
	sr->gpr[4] = regs->sp;
	sr->gpr[5] = regs->bp;
	sr->gpr[6] = regs->si;
	sr->gpr[7] = regs->di;
	sr->gpr[8] = regs->r8;
	sr->gpr[9] = regs->r9;
	sr->gpr[10] = regs->r10;
	sr->gpr[11] = regs->r11;
	sr->gpr[12] = regs->r12;
	sr->gpr[13] = regs->r13;
	sr->gpr[14] = regs->r14;
	sr->gpr[15] = regs->r15;
	sr->rip = regs->ip;
	sr->rflags = regs->flags;
	sr->mode64 = user_64bit_mode((struct pt_regs *)regs);
}

static void slop_to_regs(const struct slop_regs *sr, struct pt_regs *regs)
{
	regs->ax = sr->gpr[0];
	regs->cx = sr->gpr[1];
	regs->dx = sr->gpr[2];
	regs->bx = sr->gpr[3];
	regs->sp = sr->gpr[4];	/* e.g. popcnt %rax, %rsp */
	regs->bp = sr->gpr[5];
	regs->si = sr->gpr[6];
	regs->di = sr->gpr[7];
	regs->r8 = sr->gpr[8];
	regs->r9 = sr->gpr[9];
	regs->r10 = sr->gpr[10];
	regs->r11 = sr->gpr[11];
	regs->r12 = sr->gpr[12];
	regs->r13 = sr->gpr[13];
	regs->r14 = sr->gpr[14];
	regs->r15 = sr->gpr[15];
	regs->ip = sr->rip;
	/* only the arithmetic flags can change */
	regs->flags = (regs->flags & ~0x8d5UL) | (sr->rflags & 0x8d5UL);
}

/*
 * Return the task's in-memory FXSAVE image.  Must be called between
 * kernel_fpu_begin() and kernel_fpu_end() (the registers have then been saved
 * to fpstate and will be restored from there on return to user space).
 */
static u8 *slop_fx_area(void)
{
	/* x86_task_fpu() is an out-of-line, unexported helper with
	 * CONFIG_X86_DEBUG_FPU; this is its definition. */
	struct fpu *fpu = (struct fpu *)((void *)current + sizeof(struct task_struct));
	union fpregs_state *st = &fpu->fpstate->regs;

	if (boot_cpu_has(X86_FEATURE_XSAVE)) {
		struct xregs_state *xs = &st->xsave;
		u64 bv = xs->header.xfeatures;

		/*
		 * XSAVE{OPT,C,S} don't write components in their initial
		 * state and XRSTOR would re-initialise them: materialise the
		 * init state before editing and mark the components present.
		 */
		if (!(bv & XFEATURE_MASK_FP)) {
			struct fxregs_state *fx = &st->fxsave;

			fx->cwd = 0x37f;
			fx->swd = 0;
			fx->twd = 0;
			fx->fop = 0;
			fx->rip = 0;
			fx->rdp = 0;
			memset(fx->st_space, 0, sizeof(fx->st_space));
		}
		/* MXCSR is saved whenever SSE or AVX is requested, even with
		 * the SSE component in its init state: keep it */
		if (!(bv & XFEATURE_MASK_SSE))
			memset(st->fxsave.xmm_space, 0, sizeof(st->fxsave.xmm_space));
		xs->header.xfeatures = bv | XFEATURE_MASK_FP | XFEATURE_MASK_SSE;
	}
	return (u8 *)&st->fxsave;
}

/*
 * Live-register path.  On a user #UD the task's FPU registers are live in
 * the CPU (TIF_NEED_FPU_LOAD clear) and the die notifier runs with IRQs off,
 * so nothing else can use the FPU until we return.  Instead of
 * kernel_fpu_begin() (FXSAVE of the whole state now, FXRSTOR on the way back
 * to user space) copy just the XMM registers the instruction uses and MXCSR
 * into a scratch image, emulate, and write them back.
 */
struct slop_live {
	u8 img[512] __aligned(16);
};
static DEFINE_PER_CPU(struct slop_live, slop_live);

#define XMM_CASES(X) X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) \
	X(8) X(9) X(10) X(11) X(12) X(13) X(14) X(15)

static void xmm_read(unsigned int n, u8 *p)
{
	switch (n) {
#define X(i) case i: asm volatile("movdqu %%xmm" #i ", %0" : "=m"(*(u8 (*)[16])p)); break;
	XMM_CASES(X)
#undef X
	}
}

static void xmm_write(unsigned int n, const u8 *p)
{
	switch (n) {
#define X(i) case i: asm volatile("movdqu %0, %%xmm" #i :: "m"(*(const u8 (*)[16])p)); break;
	XMM_CASES(X)
#undef X
	}
}

static int slop_execute_live(struct slop_insn *in, struct slop_regs *sr, u32 mask)
{
	u8 *img = this_cpu_ptr(&slop_live)->img;
	u32 mx, mx2;
	unsigned long m;
	unsigned int i;
	int rc;

	asm volatile("stmxcsr %0" : "=m"(mx));
	memcpy(img + 24, &mx, 4);
	m = mask & SLOP_FPU_XMM_MASK;
	for_each_set_bit(i, &m, 16)
		xmm_read(i, img + 160 + 16 * i);
	rc = slop_execute(in, sr, img);
	/*
	 * Write back even on failure when the core clobbered the hardware
	 * registers (DPPS/DPPD run on the SSE unit).  On FPE only MXCSR flags
	 * changed in the image; the registers there are untouched.
	 */
	if (rc != SLOP_OK && rc != SLOP_FPE && !(mask & SLOP_FPU_CLOBBER))
		return rc;
	for_each_set_bit(i, &m, 16)
		xmm_write(i, img + 160 + 16 * i);
	memcpy(&mx2, img + 24, 4);
	if (mx2 != mx || (mask & SLOP_FPU_CLOBBER))
		asm volatile("ldmxcsr %0" :: "m"(mx2));
	return rc;
}

static void slop_signal(int sig, int code, unsigned long addr)
{
	struct kernel_siginfo info;
	void __user *h = current->sighand->action[sig - 1].sa.sa_handler;

	/* What do_trap() would have recorded; uprobes (uprobe_deny_signal)
	 * and the signal frame look at it. */
	current->thread.trap_nr = X86_TRAP_UD;
	current->thread.error_code = 0;
	/*
	 * A blocked or ignored synchronous fault signal must still kill, and
	 * so must a default one sent to an unkillable task (container init),
	 * like force_sig_fault() does for real faults; otherwise the task
	 * would re-execute the instruction forever.
	 */
	if (sigismember(&current->blocked, sig) || h == SIG_IGN ||
	    (h == SIG_DFL && (current->signal->flags & SIGNAL_UNKILLABLE))) {
		force_sig(sig);
		return;
	}
	clear_siginfo(&info);
	info.si_signo = sig;
	info.si_errno = 0;
	info.si_code = code;
	info.si_addr = (void __user *)addr;
	send_sig_info(sig, &info, current);
}

static int fpe_code(u32 err)
{
	if (err & 0x001)
		return FPE_FLTINV;
	if (err & 0x004)
		return FPE_FLTDIV;
	if (err & 0x008)
		return FPE_FLTOVF;
	if (err & 0x012)
		return FPE_FLTUND;
	return FPE_FLTRES;
}

/* Fetch up to 15 instruction bytes; returns the number fetched (0 = fault). */
static size_t fetch_insn(struct slop_cb *cb, u64 ip, u8 *buf)
{
	size_t n = PAGE_SIZE - (ip & (PAGE_SIZE - 1));

	if (!slop_read_mem(cb, ip, buf, 15))
		return 15;
	/* the instruction may end before an unmapped page */
	if (n < 15 && !slop_read_mem(cb, ip, buf, n))
		return n;
	return 0;
}

/*
 * Fast path: fetch a window of up to 32 code bytes (within the page, or the
 * usual 15) so the instructions following the trapping one -- usually not
 * emulatable, which ends the batch -- are decoded without another user copy.
 */
#define WIN_SIZE 32

static size_t fetch_window(struct slop_cb *cb, u64 ip, u8 *buf)
{
	size_t n = PAGE_SIZE - (ip & (PAGE_SIZE - 1));

	if (n >= WIN_SIZE)
		return slop_read_mem(cb, ip, buf, WIN_SIZE) ? 0 : WIN_SIZE;
	return fetch_insn(cb, ip, buf);
}

static void log_ud(struct pt_regs *regs, const u8 *code, size_t n)
{
	static DEFINE_RATELIMIT_STATE(rs, 5 * HZ, 10);

	if (!log_unhandled || !__ratelimit(&rs))
		return;
	pr_info("%s[%d]: unhandled #UD at %lx: %*ph\n", current->comm,
		task_pid_nr(current), regs->ip, (int)min_t(size_t, n, 15), code);
}

/* ------------------------------------------------------ slow path --- */

struct slop_work {
	struct callback_head head;
	unsigned long ip;
};

/*
 * Each queued work item holds a module reference, so rmmod fails with EBUSY
 * (instead of hanging) while e.g. a stopped task still has one pending.
 */

/* Signal code for a failed access at addr: mapped (ACCERR) or not (MAPERR). */
static int segv_code(unsigned long addr)
{
	struct mm_struct *mm = current->mm;
	int code = SEGV_MAPERR;

	if (mm && mmap_read_lock_killable(mm) == 0) {
		if (vma_lookup(mm, addr))
			code = SEGV_ACCERR;
		mmap_read_unlock(mm);
	}
	return code;
}

/*
 * After emulating an instruction with EFLAGS.TF set, report the single step
 * as a real #DB would: to uprobes if it is stepping an out-of-line copy,
 * otherwise as SIGTRAP/TRAP_TRACE (with DR_STEP for ptrace's DR6 view).
 */
static void slop_single_step(struct pt_regs *regs)
{
#ifdef CONFIG_UPROBES
	struct uprobe_task *ut = current->utask;

	if (current->mm && ut && ut->active_uprobe) {
		ut->state = UTASK_SSTEP_ACK;
		set_thread_flag(TIF_UPROBE);
		return;
	}
#endif
	current->thread.virtual_dr6 |= DR_STEP;
	slop_signal(SIGTRAP, TRAP_TRACE, regs->ip);
}

static noinline void slop_work_do(struct slop_work *w)
{
	struct pt_regs *regs = task_pt_regs(current);
	struct slop_cb cb = { .sleepable = true };
	struct slop_regs sr;
	struct slop_insn in;
	u8 code[16];
	size_t n;
	int rc;

	if ((current->flags & PF_EXITING) || regs->ip != w->ip)
		goto out;

	STAT_ADD(ST_SLOW, 1);
	regs_to_slop(regs, &sr);
	n = fetch_insn(&cb, sr.rip, code);
	if (!n) {
		STAT_ADD(ST_SEGV, 1);
		slop_signal(SIGSEGV, segv_code(sr.rip), sr.rip);
		goto out;
	}
	rc = slop_prepare(&in, &sr, code, n, &cb);
	if (rc == SLOP_NEED_MORE) {
		STAT_ADD(ST_SEGV, 1);
		slop_signal(SIGSEGV, segv_code(sr.rip + n), sr.rip + n);
		goto out;
	}
	if (rc == SLOP_UNHANDLED) {
		/* the code changed under us: what the CPU would have done */
		STAT_ADD(ST_PASS, 1);
		slop_signal(SIGILL, ILL_ILLOPN, sr.rip);
		goto out;
	}
	if (rc == SLOP_FAULT) {
		STAT_ADD(ST_SEGV, 1);
		slop_signal(SIGSEGV, segv_code(in.fault_addr), in.fault_addr);
		goto out;
	}
	if (slop_needs_fpu(&in)) {
		kernel_fpu_begin_mask(0);
		rc = slop_execute(&in, &sr, slop_fx_area());
		kernel_fpu_end();
	} else {
		rc = slop_execute(&in, &sr, NULL);
	}
	if (rc == SLOP_FPE) {
		STAT_ADD(ST_FPE, 1);
		slop_signal(SIGFPE, fpe_code(in.fpe_flags), sr.rip);
		goto out;
	}
	if (rc != SLOP_OK)
		goto out;
	rc = slop_commit(&in, &sr, &cb);
	if (rc == SLOP_FAULT) {
		STAT_ADD(ST_SEGV, 1);
		slop_signal(SIGSEGV, segv_code(in.fault_addr), in.fault_addr);
		goto out;
	}
	slop_to_regs(&sr, regs);
	STAT_ADD(ST_INSNS, 1);
	if (regs->flags & X86_EFLAGS_TF)
		slop_single_step(regs);
out:
	kfree(w);
}

static void slop_work_fn(struct callback_head *head)
{
	slop_work_do(container_of(head, struct slop_work, head));
	/* last, as a tail jump: no module code runs after the reference is
	 * dropped (this function has no stack protector epilogue) */
	module_put(THIS_MODULE);
}

static bool slop_defer(struct pt_regs *regs)
{
	struct slop_work *w = kmalloc(sizeof(*w), GFP_ATOMIC);

	if (!w)
		return false;
	if (!try_module_get(THIS_MODULE)) {
		kfree(w);
		return false;
	}
	w->ip = regs->ip;
	init_task_work(&w->head, slop_work_fn);
	if (task_work_add(current, &w->head, TWA_RESUME)) {
		module_put(THIS_MODULE);
		kfree(w);
		return false;
	}
	return true;
}

/* ------------------------------------------------------ fast path --- */

/* Returns true if the trap was consumed. IRQs are disabled. */
static bool slop_fast(struct pt_regs *regs)
{
	struct slop_cb cb = { .sleepable = false };
	struct slop_regs sr;
	struct slop_insn in;
	u8 win[WIN_SIZE];
	u64 wip = 0;
	size_t wlen = 0, off = 0;
	u8 *fx = NULL;
	int done = 0, rc = SLOP_UNHANDLED, limit;
	u32 usage;

	/* bounded: this runs with IRQs off */
	limit = clamp(READ_ONCE(max_batch), 1, 64);
	if (regs->flags & X86_EFLAGS_TF)
		limit = 1;

	regs_to_slop(regs, &sr);
	while (done < limit) {
		off = sr.rip - wip;
		if (!wlen || sr.rip < wip || off >= wlen) {
refetch:
			wip = sr.rip;
			off = 0;
			wlen = fetch_window(&cb, wip, win);
			if (!wlen) {
				rc = SLOP_FAULT;
				break;
			}
		}
		rc = slop_prepare(&in, &sr, win + off, wlen - off, &cb);
		if (rc == SLOP_NEED_MORE) {
			if (off)	/* ran off the end of the window */
				goto refetch;
			rc = SLOP_FAULT;
		}
		if (rc != SLOP_OK)
			break;
		if (!done)
			prof_sample(sr.rip, win + off, wlen - off);
		usage = slop_fpu_usage(&in);
		if (usage && !fx && !(usage & SLOP_FPU_IMAGE) &&
		    !test_thread_flag(TIF_NEED_FPU_LOAD)) {
			rc = slop_execute_live(&in, &sr, usage);
			STAT_ADD(ST_LIVE, 1);
		} else {
			/* once the registers are saved, keep using the image */
			if (usage && !fx) {
				kernel_fpu_begin_mask(0);
				fx = slop_fx_area();
				STAT_ADD(ST_IMAGE, 1);
			}
			rc = slop_execute(&in, &sr, fx);
		}
		if (rc != SLOP_OK)
			break;
		rc = slop_commit(&in, &sr, &cb);
		if (rc != SLOP_OK)
			break;
		/* the store may have modified the following code */
		if (slop_store_len(&in))
			wlen = 0;
		done++;
	}
	if (fx)
		kernel_fpu_end();

	if (done) {
		slop_to_regs(&sr, regs);
		STAT_ADD(ST_TRAPS, 1);
		STAT_ADD(ST_INSNS, done);
		if (regs->flags & X86_EFLAGS_TF)
			slop_single_step(regs);
		/* a failing later instruction simply traps again */
		return true;
	}

	switch (rc) {
	case SLOP_FAULT:
		/* page not present (or a real fault): retry where we can sleep */
		if (slop_defer(regs)) {
			STAT_ADD(ST_TRAPS, 1);
			return true;
		}
		return false;
	case SLOP_FPE:
		STAT_ADD(ST_TRAPS, 1);
		STAT_ADD(ST_FPE, 1);
		slop_signal(SIGFPE, fpe_code(in.fpe_flags), regs->ip);
		return true;
	default:
		STAT_ADD(ST_PASS, 1);
		log_ud(regs, win + off, wlen - off);
		return false;
	}
}

static int slop_die_notify(struct notifier_block *nb, unsigned long val, void *data)
{
	struct die_args *args = data;

	if (val != DIE_TRAP || args->trapnr != X86_TRAP_UD)
		return NOTIFY_DONE;
	/* flat 64-bit or 32-bit user code only (not LDT / 16-bit segments) */
	if (!user_mode(args->regs) ||
	    (args->regs->cs != __USER_CS && args->regs->cs != __USER32_CS))
		return NOTIFY_DONE;
	return slop_fast(args->regs) ? NOTIFY_STOP : NOTIFY_DONE;
}

static struct notifier_block slop_nb = {
	.notifier_call = slop_die_notify,
	/* first in the die chain: #UD traps are our hot path */
	.priority = INT_MAX,
};

/* ------------------------------------- experimental CPUID override --- */

/*
 * AMD K8 (rev F+) / K10 / family 11h-14h have MSRC001_1004 "CPUID features"
 * whose upper half is returned in CPUID(1).ECX.  Setting bits there makes
 * user space believe the CPU has SSSE3/SSE4.1/SSE4.2; the instructions then
 * trap and are emulated.  The kernel's own (cached) feature view is not
 * affected.  Applied on every online CPU, verified with CPUID, undone on
 * offline/unload.
 */
#define MSR_AMD_CPUID_FEATURES 0xc0011004
#define FAKE_ECX_BITS (BIT(9) | BIT(19) | BIT(20)) /* SSSE3 SSE4.1 SSE4.2 */

static DEFINE_PER_CPU(u64, cpuid_saved);
static DEFINE_PER_CPU(bool, cpuid_changed);
static enum cpuhp_state cpuid_hp_state;
static atomic_t cpuid_ok_cpus = ATOMIC_INIT(0);

static int fake_cpuid_online(unsigned int cpu)
{
	u64 old, new;
	u32 eax, ebx, ecx, edx;

	if (rdmsrq_safe(MSR_AMD_CPUID_FEATURES, &old))
		return 0;
	new = old | ((u64)FAKE_ECX_BITS << 32);
	if (new == old || wrmsrq_safe(MSR_AMD_CPUID_FEATURES, new))
		return 0;
	cpuid(1, &eax, &ebx, &ecx, &edx);
	if ((ecx & FAKE_ECX_BITS) != FAKE_ECX_BITS) {
		wrmsrq_safe(MSR_AMD_CPUID_FEATURES, old);
		return 0;
	}
	this_cpu_write(cpuid_saved, old);
	this_cpu_write(cpuid_changed, true);
	atomic_inc(&cpuid_ok_cpus);
	return 0;
}

static int fake_cpuid_offline(unsigned int cpu)
{
	if (this_cpu_read(cpuid_changed)) {
		wrmsrq_safe(MSR_AMD_CPUID_FEATURES, this_cpu_read(cpuid_saved));
		this_cpu_write(cpuid_changed, false);
		atomic_dec(&cpuid_ok_cpus);
	}
	return 0;
}

static void fake_cpuid_restore(void *unused)
{
	fake_cpuid_offline(smp_processor_id());
}

static int fake_cpuid_reboot(struct notifier_block *nb, unsigned long a, void *b)
{
	on_each_cpu(fake_cpuid_restore, NULL, 1);
	return NOTIFY_DONE;
}

static struct notifier_block cpuid_reboot_nb = {
	.notifier_call = fake_cpuid_reboot,
};

static void fake_cpuid_init(void)
{
	int ret;

	/* K8 (0Fh) needs a password to write the MSR: not supported */
	if (boot_cpu_data.x86_vendor != X86_VENDOR_AMD ||
	    boot_cpu_data.x86 < 0x10 || boot_cpu_data.x86 > 0x14) {
		pr_warn("fake_cpuid: only supported on AMD family 10h-14h, ignoring\n");
		return;
	}
	ret = cpuhp_setup_state(CPUHP_AP_ONLINE_DYN, "slopinator:cpuid",
				fake_cpuid_online, fake_cpuid_offline);
	if (ret < 0) {
		pr_warn("fake_cpuid: cpuhp setup failed: %d\n", ret);
		return;
	}
	cpuid_hp_state = ret;
	if (atomic_read(&cpuid_ok_cpus)) {
		/*
		 * Programs cache CPUID: after an unload they would execute
		 * SSE4 with nobody emulating it.  Pin the module, and undo
		 * the override before kexec (the MSR survives into the next
		 * kernel, which would then use SSE4 itself).
		 */
		__module_get(THIS_MODULE);
		register_reboot_notifier(&cpuid_reboot_nb);
	}
	pr_info("fake_cpuid: CPUID override active on %d CPU(s)\n",
		atomic_read(&cpuid_ok_cpus));
}

static void fake_cpuid_exit(void)
{
	if (cpuid_hp_state > 0)
		cpuhp_remove_state(cpuid_hp_state);
}

/* ------------------------------------------------------------ init --- */

static int __init slop_init(void)
{
	int ret;

	if (!boot_cpu_has(X86_FEATURE_FXSR) || !boot_cpu_has(X86_FEATURE_XMM2)) {
		pr_err("CPU without FXSR/SSE2 is not supported\n");
		return -ENODEV;
	}
	ret = register_die_notifier(&slop_nb);
	if (ret)
		return ret;
	if (fake_cpuid)
		fake_cpuid_init();
	pr_info("loaded (SSSE3/SSE4.1/SSE4.2%s%s emulation, batch %d)\n",
		boot_cpu_has(X86_FEATURE_POPCNT) ? "" : "/POPCNT",
		boot_cpu_has(X86_FEATURE_MOVBE) ? "" : "/MOVBE", max_batch);
	return 0;
}

static void __exit slop_exit(void)
{
	fake_cpuid_exit();
	unregister_die_notifier(&slop_nb);	/* includes synchronize_rcu() */
	/* no deferred work can be pending: each one holds a module reference */
	pr_info("unloaded\n");
}

module_init(slop_init);
module_exit(slop_exit);
