// SPDX-License-Identifier: GPL-2.0
//! Empty `compiler_builtins` crate for the kernel build of the emulator core.
//! Builtins that LLVM might call (memcpy, memset, ...) are provided by the
//! kernel itself; anything else shows up as an unresolved symbol at modpost
//! time and fails the build loudly.
#![allow(internal_features)]
#![feature(compiler_builtins)]
#![compiler_builtins]
#![no_builtins]
#![no_std]
