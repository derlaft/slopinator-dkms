# SPDX-License-Identifier: GPL-2.0
#
# The emulator core is Rust (rust/src), compiled to a single object with the
# kernel's code-generation constraints (soft-float, no red zone, kernel code
# model, retpolines/return thunks).  It needs no Rust support in the kernel:
# only `rustc` and the Rust library sources (`rust-src`) on the build host.
# `core` is compiled from rust-src with the same flags (needed for inlining);
# the resulting object references nothing from it at link time (panics
# abort), so only slopemu.o is linked into the module.  objtool runs on it
# like on any C object, so its return-thunk/retpoline call sites get listed
# in .return_sites/.retpoline_sites and are patched at module load.

obj-m := slopinator.o
slopinator-y := src/slopinator_main.o slopemu.o

ccflags-y += -I$(src)/include

RUSTC ?= rustc
RUST_LIB_SRC ?= $(firstword $(wildcard \
	$(shell $(RUSTC) --print sysroot 2>/dev/null)/lib/rustlib/src/rust/library \
	/usr/lib/rustlib/src/rust/library \
	/usr/src/rustc-*/library))

SLOP_RUSTFLAGS := --target x86_64-unknown-none \
	-Copt-level=2 -Ccodegen-units=1 -Cdebuginfo=0 \
	-Cpanic=immediate-abort -Zunstable-options \
	-Ccode-model=kernel -Crelocation-model=static -Cno-redzone=y -Zplt=yes \
	-Cforce-unwind-tables=n -Cembed-bitcode=n -Cjump-tables=n \
	--cap-lints=warn
ifdef CONFIG_MITIGATION_RETPOLINE
SLOP_RUSTFLAGS += -Zretpoline-external-thunk -Zindirect-branch-cs-prefix
endif
ifdef CONFIG_MITIGATION_RETHUNK
SLOP_RUSTFLAGS += -Zfunction-return=thunk-extern
SLOP_RUSTCFG += --cfg slop_rethunk
endif
# Same function padding as the kernel's own Rust code (call depth tracking).
ifdef CONFIG_CALL_PADDING
SLOP_RUSTFLAGS += -Zpatchable-function-entry=$(CONFIG_FUNCTION_PADDING_BYTES),$(CONFIG_FUNCTION_PADDING_BYTES)
endif
ifdef CONFIG_X86_KERNEL_IBT
SLOP_RUSTFLAGS += -Zcf-protection=branch
endif

SLOP_RS := $(wildcard $(src)/rust/src/*.rs)
RB := $(obj)/rust-build

quiet_cmd_rustcore = RUSTC   $@
      cmd_rustcore = mkdir -p $(RB) && \
	RUSTC_BOOTSTRAP=1 $(RUSTC) $(SLOP_RUSTFLAGS) --edition 2024 --crate-type rlib \
		--crate-name core $(RUST_LIB_SRC)/core/src/lib.rs --cap-lints=allow \
		-o $(RB)/libcore.rlib && \
	RUSTC_BOOTSTRAP=1 $(RUSTC) $(SLOP_RUSTFLAGS) --edition 2021 --crate-type rlib \
		--crate-name compiler_builtins $(src)/rust/kbuild/compiler_builtins.rs \
		--extern core=$(RB)/libcore.rlib -o $(RB)/libcompiler_builtins.rlib && \
	RUSTC_BOOTSTRAP=1 $(RUSTC) $(SLOP_RUSTFLAGS) $(SLOP_RUSTCFG) --edition 2021 \
		--crate-type lib --crate-name slopemu $(src)/rust/src/lib.rs \
		-L $(RB) --extern core=$(RB)/libcore.rlib --emit=obj -o $@ && \
	if $(OBJDUMP) -r $@ | grep -q -E 'GOTPCREL|GOTOFF|TLSGD'; then \
		echo "slopinator: $@ has relocations the module loader can't handle" >&2; \
		rm -f $@; exit 1; fi && \
	if $(OBJDUMP) -d $@ | grep -q -w ud2; then \
		echo "slopinator: $@ contains ud2 (a reachable Rust panic/abort); that would oops the kernel" >&2; \
		rm -f $@; exit 1; fi \
	$(cmd_objtool)

targets += slopemu.o
$(obj)/slopemu.o: $(SLOP_RS) $(src)/rust/kbuild/compiler_builtins.rs FORCE
	@test -n "$(RUST_LIB_SRC)" || { echo "slopinator: Rust library sources not found (install rust-src)"; exit 1; }
	$(call if_changed,rustcore)
